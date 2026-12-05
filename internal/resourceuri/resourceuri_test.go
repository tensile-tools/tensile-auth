package resourceuri_test

import (
	"strings"
	"testing"

	"tensile.tools/auth/internal/resourceuri"
)

func TestCanonical(t *testing.T) {
	t.Parallel()
	good := map[string]string{
		"https://mcp.example.com/mcp":       "https://mcp.example.com/mcp",
		"https://mcp.example.com/mcp/":      "https://mcp.example.com/mcp",
		"HTTPS://MCP.Example.COM/mcp":       "https://mcp.example.com/mcp",
		"https://mcp.example.com":           "https://mcp.example.com",
		"https://mcp.example.com/":          "https://mcp.example.com",
		"https://mcp.example.com:8443":      "https://mcp.example.com:8443",
		"http://localhost:8080/mcp":         "http://localhost:8080/mcp",
		"http://127.0.0.1:8080/mcp":         "http://127.0.0.1:8080/mcp",
		"https://mcp.example.com/Case/Path": "https://mcp.example.com/Case/Path",
	}
	for in, want := range good {
		if got, err := resourceuri.Canonical(in); err != nil || got != want {
			t.Errorf("Canonical(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, bad := range []string{
		"", "mcp.example.com", "https://mcp.example.com#frag", "https://mcp.example.com/mcp?x=1",
		"https://user@mcp.example.com/", "http://mcp.example.com/mcp", "ftp://mcp.example.com",
		"https:///nohost", "javascript:alert(1)", "https://mcp.example.com/a b",
		"https://mcp.example.com/" + strings.Repeat("a", resourceuri.MaxLen),
	} {
		if got, err := resourceuri.Canonical(bad); err == nil {
			t.Errorf("Canonical(%q) = %q, want an error", bad, got)
		}
	}
}
