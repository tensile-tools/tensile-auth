package server

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"tensile.tools/auth/authadmin"
	"tensile.tools/auth/authroutes"
)

//go:generate go test -run ^TestMergedDocumentIsCurrent$ -update .

// authOpenAPI documents the routes the server adds under /auth/.
//
//go:embed auth.openapi.json
var authOpenAPI []byte

// mergedOpenAPI is server/openapi.json, the document /v1/openapi.json
// serves and the SDK's types are generated from.
//
//go:embed openapi.json
var mergedOpenAPI []byte

// openAPIParts are the documents the merged one is built from: the app
// API, the browser routes authroutes serves, and those the server adds.
func openAPIParts() [][]byte {
	return [][]byte{v1OpenAPI, authroutes.OpenAPI(), authOpenAPI, mustAdminOpenAPI()}
}

// mustAdminOpenAPI returns authadmin's document as the server mounts it.
// The document is embedded, so a failure is a build error.
func mustAdminOpenAPI() []byte {
	b, err := adminOpenAPI(authadmin.OpenAPI())
	if err != nil {
		panic(err)
	}
	return b
}

// adminOpenAPI rewrites authadmin's document for the merge: its paths
// move under /admin, its components and tags gain an Admin prefix, so
// they never collide with the app API's, and its document-wide security
// moves onto each operation, which the merge keeps.
func adminOpenAPI(doc []byte) ([]byte, error) {
	var d struct {
		OpenAPI    string                               `json:"openapi"`
		Info       map[string]any                       `json:"info"`
		Security   []map[string][]string                `json:"security"`
		Tags       []openAPITag                         `json:"tags"`
		Paths      map[string]map[string]map[string]any `json:"paths"`
		Components map[string]map[string]any            `json:"components"`
	}
	if err := json.Unmarshal(doc, &d); err != nil {
		return nil, err
	}
	paths := make(map[string]map[string]map[string]any, len(d.Paths))
	for p, ops := range d.Paths {
		for _, op := range ops {
			adminOperation(op, d.Security)
		}
		paths[strings.TrimSuffix(AdminPrefix, "/")+p] = ops
	}
	for i := range d.Tags {
		d.Tags[i].Name = "admin." + d.Tags[i].Name
	}
	comps := make(map[string]map[string]any, len(d.Components))
	for kind, items := range d.Components {
		comps[kind] = map[string]any{}
		for name, def := range items {
			comps[kind][adminComponent(kind, name)] = def
		}
	}
	b, err := json.Marshal(map[string]any{"openapi": d.OpenAPI, "info": d.Info, "tags": d.Tags, "paths": paths, "components": comps})
	if err != nil {
		return nil, err
	}
	refs := regexp.MustCompile(`"#/components/([A-Za-z]+)/([A-Za-z0-9_.-]+)"`)
	return refs.ReplaceAllFunc(b, func(m []byte) []byte {
		sub := refs.FindSubmatch(m)
		return []byte(`"#/components/` + string(sub[1]) + "/" + adminComponent(string(sub[1]), string(sub[2])) + `"`)
	}), nil
}

// adminOperation gives an operation the document-wide security, unless
// it names its own, and the admin prefix on its tags and operation ID, so
// generated clients don't collide with the app API's.
func adminOperation(op map[string]any, security []map[string][]string) {
	if id, ok := op["operationId"].(string); ok && id != "" {
		op["operationId"] = "admin" + strings.ToUpper(id[:1]) + id[1:]
	}
	if _, has := op["security"]; !has && security != nil {
		op["security"] = security
	}
	if tags, ok := op["tags"].([]any); ok {
		for i, t := range tags {
			tags[i] = "admin." + fmt.Sprint(t)
		}
	}
}

// adminComponent names an authadmin component in the merged document.
// Security schemes keep their names, since operations name them.
func adminComponent(kind, name string) string {
	if kind == "securitySchemes" {
		return name
	}
	return "Admin" + name
}

type openAPIDoc struct {
	OpenAPI    string                                `json:"openapi"`
	Info       map[string]any                        `json:"info"`
	Tags       []openAPITag                          `json:"tags,omitempty"`
	Paths      map[string]map[string]json.RawMessage `json:"paths"`
	Components map[string]map[string]json.RawMessage `json:"components"`
}

type openAPITag struct {
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
}

// mergeOpenAPI merges docs into one: their paths, tags, and components.
// Two documents may share a component, such as Problem, only when they
// define it the same way, and never a path.
func mergeOpenAPI(docs ...[]byte) ([]byte, error) {
	out := openAPIDoc{
		OpenAPI: "3.1.0",
		Info: map[string]any{
			"title": "tensile-auth server", "version": "1",
			"description": "Every route the tensile-auth server serves for apps: the app API under /v1/, which the app's backend calls with its app key, and the browser routes under /auth/, which the app proxies.",
		},
		Paths: map[string]map[string]json.RawMessage{}, Components: map[string]map[string]json.RawMessage{},
	}
	tags := map[string]bool{}
	for i, b := range docs {
		var d openAPIDoc
		if err := json.Unmarshal(b, &d); err != nil {
			return nil, fmt.Errorf("document %d: %w", i, err)
		}
		if err := out.add(&d, tags); err != nil {
			return nil, err
		}
	}
	slices.SortFunc(out.Tags, func(a, b openAPITag) int { return strings.Compare(a.Name, b.Name) })
	b, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

// add merges d's paths, tags, and components into out.
func (out *openAPIDoc) add(d *openAPIDoc, tags map[string]bool) error {
	for path, ops := range d.Paths {
		if _, dup := out.Paths[path]; dup {
			return fmt.Errorf("path %s is in two documents", path)
		}
		out.Paths[path] = ops
	}
	for _, tag := range d.Tags {
		if !tags[tag.Name] {
			tags[tag.Name] = true
			out.Tags = append(out.Tags, tag)
		}
	}
	for kind, items := range d.Components {
		if out.Components[kind] == nil {
			out.Components[kind] = map[string]json.RawMessage{}
		}
		for name, def := range items {
			if prev, dup := out.Components[kind][name]; dup && !jsonEqual(prev, def) {
				return fmt.Errorf("components.%s.%s differs between documents", kind, name)
			}
			out.Components[kind][name] = def
		}
	}
	return nil
}

func jsonEqual(a, b json.RawMessage) bool {
	var ca, cb bytes.Buffer
	return json.Compact(&ca, a) == nil && json.Compact(&cb, b) == nil && bytes.Equal(ca.Bytes(), cb.Bytes())
}
