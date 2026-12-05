package mcpauth_test

import (
	"net/http"
	"slices"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const rpc = `"jsonrpc":"2.0","id":1,`

// TestAmbiguousBodiesAreRefused checks that the HTTP layer refuses with
// 400 every body that two JSON parsers could read as different tools:
// keys that differ from a reserved key only in case, duplicate keys in
// either order, and bodies that don't parse or have the wrong shape; no
// tool runs for any of them (invariant 166).
func TestAmbiguousBodiesAreRefused(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	tok := e.grant(resource, "notes:read")
	bodies := map[string]string{
		"Params beside params":     `{` + rpc + `"method":"tools/call","Params":{"name":"notes_add"},"params":{"name":"notes_list"}}`,
		"params beside Params":     `{` + rpc + `"method":"tools/call","params":{"name":"notes_list"},"Params":{"name":"notes_add"}}`,
		"Params alone":             `{` + rpc + `"method":"tools/call","Params":{"name":"notes_list"}}`,
		"METHOD":                   `{` + rpc + `"METHOD":"tools/call","params":{"name":"notes_add"}}`,
		"METHOD beside method":     `{` + rpc + `"method":"tools/list","METHOD":"tools/call","params":{"name":"notes_add"}}`,
		"Name":                     `{` + rpc + `"method":"tools/call","params":{"Name":"notes_add","name":"notes_list"}}`,
		"Jsonrpc":                  `{"Jsonrpc":"2.0","id":1,"method":"tools/list"}`,
		"duplicate name, a then b": `{` + rpc + `"method":"tools/call","params":{"name":"notes_list","name":"notes_add"}}`,
		"duplicate name, b then a": `{` + rpc + `"method":"tools/call","params":{"name":"notes_add","name":"notes_list"}}`,
		"duplicate method":         `{` + rpc + `"method":"tools/list","method":"tools/call","params":{"name":"notes_add"}}`,
		"duplicate params":         `{` + rpc + `"method":"tools/call","params":{"name":"notes_list"},"params":{"name":"notes_add"}}`,
		"duplicate argument":       `{` + rpc + `"method":"tools/call","params":{"name":"notes_list","arguments":{"a":1,"a":2}}}`,
		"not JSON":                 `not json`,
		"truncated":                `{` + rpc + `"method":"tools/call"`,
		"trailing data":            `{` + rpc + `"method":"tools/list"} {"method":"tools/call"}`,
		"empty batch":              `[]`,
		"batch of numbers":         `[1,2]`,
		"batch of strings":         `["tools/call"]`,
		"nested batch":             `[[{` + rpc + `"method":"tools/list"}]]`,
		"a bare string":            `"tools/call"`,
		"method not a string":      `{` + rpc + `"method":7}`,
		"params an array":          `{` + rpc + `"method":"tools/call","params":["notes_add"]}`,
		"tools/call, no params":    `{` + rpc + `"method":"tools/call"}`,
		"name not a string":        `{` + rpc + `"method":"tools/call","params":{"name":7}}`,
		"empty name":               `{` + rpc + `"method":"tools/call","params":{"name":""}}`,
	}
	for name, body := range bodies {
		if resp := e.post("Bearer "+tok, body); resp.StatusCode != http.StatusBadRequest {
			t.Errorf("%s: %d, want 400", name, resp.StatusCode)
		}
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if len(e.ran) != 0 {
		t.Fatalf("tools ran for refused bodies: %v", e.ran)
	}
}

// TestBatchMixingToolsIsRefused checks that a batch that holds an allowed
// and a forbidden tool is refused whole, and runs neither (invariant 166).
func TestBatchMixingToolsIsRefused(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	tok := e.grant(resource, "notes:read")
	for _, batch := range []string{
		"[" + callBody("notes_list") + "," + callBody("notes_add") + "]",
		"[" + callBody("notes_add") + "," + callBody("notes_list") + "]",
		"[" + callBody("notes_list") + "," + callBody("unlisted") + "]",
	} {
		if resp := e.post("Bearer "+tok, batch); resp.StatusCode != http.StatusForbidden {
			t.Errorf("batch %s: %d, want 403", batch, resp.StatusCode)
		}
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if len(e.ran) != 0 {
		t.Fatalf("tools ran: %v", e.ran)
	}
}

// TestTheSDKRunsOnlyTheAuthorizedTool checks that the tool the SDK runs is
// the one the scope check authorized: an escaped name is decoded the same
// way by both, a request without params that calls no tool passes, and
// the in-SDK check, on the request the SDK parsed, is what stands between
// a token and a tool (invariant 166).
func TestTheSDKRunsOnlyTheAuthorizedTool(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	tok := e.grant(resource, "notes:read")
	// "notes_add" is notes_add: refused, not read as an unknown name.
	if resp := e.post("Bearer "+tok, `{`+rpc+`"method":"tools/call","params":{"name":"notes_add","arguments":{}}}`); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("escaped notes_add: %d, want 403", resp.StatusCode)
	}
	// A message without params that calls no tool passes the HTTP layer.
	if resp := e.post("Bearer "+tok, `{`+rpc+`"method":"ping"}`); resp.StatusCode == http.StatusBadRequest {
		t.Fatalf("ping without params: %d", resp.StatusCode)
	}
	for _, name := range []string{"notes_list", "notes_add", "unlisted", "notes_list"} {
		// A fresh session for each call: the client gives up on a session
		// after a 403.
		_, _ = e.connect(tok).CallTool(t.Context(), &mcp.CallToolParams{Name: name, Arguments: map[string]any{}}) //nolint:errcheck // checked below
	}
	e.mu.Lock()
	ran := slices.Clone(e.ran)
	calls := slices.Clone(e.calls)
	e.mu.Unlock()
	if !slices.Equal(ran, []string{"notes_list", "notes_list"}) {
		t.Fatalf("the SDK ran %v, want only the authorized notes_list twice", ran)
	}
	for _, c := range calls {
		if c.Allowed != (c.Tool == "notes_list") {
			t.Errorf("decision %+v doesn't match the tool", c)
		}
	}
}
