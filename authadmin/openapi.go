package authadmin

// OpenAPI returns the OpenAPI 3.1 document of the routes [New] serves, with
// paths relative to where the handler is mounted. The tensile-auth server
// merges it, under /admin, into the document it publishes.
func OpenAPI() []byte { return append([]byte(nil), openAPI...) }
