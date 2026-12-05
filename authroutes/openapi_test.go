package authroutes_test

import (
	"encoding/json"
	"maps"
	"slices"
	"strings"
	"testing"

	auth "tensile.tools/auth"
	"tensile.tools/auth/authhttp"
	"tensile.tools/auth/authroutes"
	"tensile.tools/auth/memstore"
	"tensile.tools/auth/passkey"
	"tensile.tools/auth/preset"
)

// TestOpenAPIMatchesTheRoutes is the drift test: every route Mount can
// serve is documented and every documented operation is a route, public
// routes need no credential, and every other route names its need's
// action.
func TestOpenAPIMatchesTheRoutes(t *testing.T) {
	t.Parallel()
	var doc struct {
		Paths map[string]map[string]struct {
			Security []map[string][]string `json:"security"`
			Action   string                `json:"x-tensile-action"`
		} `json:"paths"`
	}
	if err := json.Unmarshal(authroutes.OpenAPI(), &doc); err != nil {
		t.Fatal(err)
	}
	// Every optional route: passwords, TOTP, recovery, and a preset from
	// newAppWith, and device-bound sessions from a mount of their own.
	routes := map[string]authhttp.Rule{}
	standard := preset.MustGet(preset.Standard)
	for _, r := range newAppWith(t, &standard).mux.Routes() {
		routes[r.Pattern] = r.Rule
	}
	svc, err := auth.New(memstore.New(), auth.WithLimiter(allowAll{}))
	if err != nil {
		t.Fatal(err)
	}
	pk, err := passkey.New(svc, memstore.New(), passkey.Config{RPID: rp.ID, Origins: []string{rp.Origin}})
	if err != nil {
		t.Fatal(err)
	}
	mux := authhttp.NewMux(svc, authhttp.WithClientIP())
	authroutes.Mount(mux, authroutes.Config{Passkeys: pk, PasskeyOnly: true, DeviceBound: true})
	for _, r := range mux.Routes() {
		routes[r.Pattern] = r.Rule
	}
	var documented []string
	for path, ops := range doc.Paths {
		for method, op := range ops {
			pattern := strings.ToUpper(method) + " " + path
			documented = append(documented, pattern)
			rule, ok := routes[pattern]
			if !ok {
				continue
			}
			if rule.IsPublic() != (len(op.Security) == 0) {
				t.Errorf("%s: public %v, but the document's security is %v", pattern, rule.IsPublic(), op.Security)
			}
			if !rule.IsPublic() && op.Action != rule.Requirement().Action {
				t.Errorf("%s: action %q, documented %q", pattern, rule.Requirement().Action, op.Action)
			}
		}
	}
	served := slices.Sorted(maps.Keys(routes))
	slices.Sort(documented)
	if !slices.Equal(served, documented) {
		t.Errorf("routes %v\ndocument %v", served, documented)
	}
}
