package oauth

import (
	"fmt"
	"slices"

	"github.com/zitadel/oidc/v3/pkg/oidc"

	auth "tensile.tools/auth"
	"tensile.tools/auth/internal/resourceuri"
)

// Resource is a protected resource (RFC 8707), such as an MCP server, that
// clients may ask for tokens for with the resource parameter. Every token
// of a grant for a resource carries its URI as auth.Principal.Resource,
// the token's audience.
type Resource struct {
	// URI identifies the resource, for example
	// "https://mcp.example.com/mcp": https, or http on a loopback host
	// during development, without user info, query, or fragment. The
	// provider stores it in canonical form, with the scheme and host in
	// lower case and no trailing slash, and matches requests after putting
	// them in the same form.
	URI string
	// Name is shown on the consent page. Required.
	Name string
	// Scopes is the most a token for the resource may hold, besides the
	// OpenID Connect scopes. Required.
	Scopes []string
}

// newResources checks and indexes the configured resources by canonical
// URI.
func newResources(in []Resource) (map[string]*Resource, error) {
	out := make(map[string]*Resource, len(in))
	for i := range in {
		r := in[i]
		uri, err := resourceuri.Canonical(r.URI)
		switch {
		case err != nil:
			return nil, fmt.Errorf("%w: resource %q must be an https URI without query or fragment",
				auth.ErrInvalidInput, r.URI)
		case r.Name == "":
			return nil, fmt.Errorf("%w: resource %q needs a Name", auth.ErrInvalidInput, r.URI)
		case len(r.Scopes) == 0:
			return nil, fmt.Errorf("%w: resource %q needs Scopes", auth.ErrInvalidInput, r.URI)
		case out[uri] != nil:
			return nil, fmt.Errorf("%w: resource %q is configured twice", auth.ErrInvalidInput, uri)
		}
		r.URI, r.Scopes = uri, slices.Clone(r.Scopes)
		out[uri] = &r
	}
	return out, nil
}

// errInvalidTarget is the error for a resource the provider doesn't serve
// or a request that names more than one.
func errInvalidTarget() *oidc.Error {
	return oidc.ErrInvalidTarget().WithDescription("the resource isn't one this server issues tokens for")
}

// requestedResource returns the registered resource that the resource
// parameters of a request name, or nil when they name none. More than one
// resource, or one that isn't registered, is invalid_target.
func (p *Provider) requestedResource(values []string) (*Resource, error) {
	switch len(values) {
	case 0:
		return nil, nil //nolint:nilnil // naming no resource is valid
	case 1:
	default:
		return nil, errInvalidTarget()
	}
	uri, err := resourceuri.Canonical(values[0])
	if err != nil {
		return nil, errInvalidTarget()
	}
	r := p.resources[uri]
	if r == nil {
		return nil, errInvalidTarget()
	}
	return r, nil
}

// narrowToResource keeps the scopes in scopes that r allows, and the
// OpenID Connect scopes. With a nil r it returns scopes unchanged.
func narrowToResource(scopes []string, r *Resource) []string {
	if r == nil {
		return scopes
	}
	out := make([]string, 0, len(scopes))
	for _, s := range scopes {
		if isProtocolScope(s) || slices.Contains(r.Scopes, s) {
			out = append(out, s)
		}
	}
	return out
}
