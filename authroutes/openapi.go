package authroutes

import _ "embed"

//go:embed openapi.json
var openAPI []byte

// OpenAPI returns the OpenAPI 3.1 document of the routes [Mount] serves,
// with every optional route included. Each operation that isn't public
// names its need's action in x-tensile-action. The tensile-auth server
// merges it into the document it publishes.
func OpenAPI() []byte { return append([]byte(nil), openAPI...) }
