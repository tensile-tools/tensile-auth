package authadmin

import (
	"encoding/json"
	"net/http"
	"reflect"
	"slices"
	"sort"
	"strings"
	"testing"

	auth "tensile.tools/auth"
	"tensile.tools/auth/memstore"
)

type openAPIDoc struct {
	Paths      map[string]map[string]json.RawMessage `json:"paths"`
	Components struct {
		Schemas map[string]struct {
			Properties map[string]json.RawMessage `json:"properties"`
			Required   []string                   `json:"required"`
			Enum       []string                   `json:"enum"`
		} `json:"schemas"`
	} `json:"components"`
}

func loadOpenAPI(t *testing.T) *openAPIDoc {
	t.Helper()
	var doc openAPIDoc
	if err := json.Unmarshal(openAPI, &doc); err != nil {
		t.Fatalf("openapi.json: %v", err)
	}
	return &doc
}

func testHandler(t *testing.T) *handler {
	t.Helper()
	svc, err := auth.New(memstore.New())
	if err != nil {
		t.Fatal(err)
	}
	h, err := New(svc, func(*http.Request, auth.Principal) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	hh, ok := h.(*handler)
	if !ok {
		t.Fatalf("New returned %T", h)
	}
	return hh
}

func TestOpenAPIMatchesHandlers(t *testing.T) {
	t.Parallel()
	doc := loadOpenAPI(t)
	var documented, served []string
	for path, ops := range doc.Paths {
		for method := range ops {
			if method != "parameters" {
				documented = append(documented, strings.ToUpper(method)+" "+path)
			}
		}
	}
	for _, rt := range testHandler(t).routes {
		served = append(served, rt.method+" "+rt.path)
	}
	sort.Strings(documented)
	sort.Strings(served)
	if !slices.Equal(documented, served) {
		t.Fatalf("openapi.json documents\n\t%s\nbut the handler serves\n\t%s",
			strings.Join(documented, "\n\t"), strings.Join(served, "\n\t"))
	}
}

func TestOpenAPIMatchesJSON(t *testing.T) {
	t.Parallel()
	doc := loadOpenAPI(t)
	types := map[string]any{
		"Error": auth.Problem{}, "Challenge": auth.Challenge{},
		"User": userJSON{}, "Session": sessionJSON{}, "Agent": agentJSON{}, "Actor": actorJSON{},
		"Event": eventJSON{}, "Alert": alertJSON{},
		"UserList": userListJSON{}, "UserBody": userBodyJSON{}, "SessionList": sessionListJSON{},
		"SessionTree": sessionTreeJSON{}, "AgentList": agentListJSON{}, "AgentBody": agentBodyJSON{},
		"EventList": eventListJSON{}, "AlertList": alertListJSON{}, "Me": meJSON{}, "Profile": profileJSON{}, "Stats": statsJSON{}, "AgentCounts": agentCountsJSON{}, "ChainStatus": chainJSON{},
		"Connection": connectionJSON{}, "ConnectionList": connectionListJSON{},
	}
	for name, v := range types {
		schema, ok := doc.Components.Schemas[name]
		if !ok {
			t.Errorf("openapi.json has no schema %s", name)
			continue
		}
		var props, required []string
		for p := range schema.Properties {
			props = append(props, p)
		}
		required = slices.Clone(schema.Required)
		fields, always := jsonFields(reflect.TypeOf(v))
		sort.Strings(props)
		sort.Strings(required)
		if !slices.Equal(props, fields) {
			t.Errorf("schema %s has properties %v, but the Go type has fields %v", name, props, fields)
		}
		if !slices.Equal(required, always) {
			t.Errorf("schema %s requires %v, but the Go type always sends %v", name, required, always)
		}
	}
	var want []string
	for _, c := range codes {
		want = append(want, string(c))
	}
	got := doc.Components.Schemas["ErrorCode"].Enum
	sort.Strings(want)
	sort.Strings(got)
	if !slices.Equal(got, want) {
		t.Errorf("ErrorCode enum is %v, but the package defines %v", got, want)
	}
}

// jsonFields returns the JSON names of t's fields, and those without
// omitempty, sorted.
func jsonFields(t reflect.Type) (all, always []string) {
	for f := range t.Fields() {
		name, opts, _ := strings.Cut(f.Tag.Get("json"), ",")
		all = append(all, name)
		if !strings.Contains(opts, "omitempty") {
			always = append(always, name)
		}
	}
	sort.Strings(all)
	sort.Strings(always)
	return all, always
}

// TestOpenAPIRefsResolve fails on a $ref to a schema, response, or
// parameter the document doesn't define.
func TestOpenAPIRefsResolve(t *testing.T) {
	t.Parallel()
	var doc map[string]any
	if err := json.Unmarshal(openAPI, &doc); err != nil {
		t.Fatal(err)
	}
	var walk func(v any)
	walk = func(v any) {
		switch x := v.(type) {
		case map[string]any:
			if ref, ok := x["$ref"].(string); ok {
				node := any(doc)
				for _, part := range strings.Split(strings.TrimPrefix(ref, "#/"), "/") {
					m, ok := node.(map[string]any)
					if !ok {
						t.Errorf("$ref %s doesn't resolve", ref)
						return
					}
					if node, ok = m[part]; !ok {
						t.Errorf("$ref %s doesn't resolve", ref)
						return
					}
				}
			}
			for _, c := range x {
				walk(c)
			}
		case []any:
			for _, c := range x {
				walk(c)
			}
		}
	}
	walk(doc)
}
