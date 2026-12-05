package mcpauth

import (
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// MiddlewareForTest exposes the SDK middleware Handler installs.
func (p *Protector) MiddlewareForTest() mcp.Middleware { return p.middleware() }

// SetJWTClock replaces the clock of a verifier from JWT.
func SetJWTClock(v Verifier, now func() time.Time) { v.(*jwtVerifier).now = now } //nolint:errcheck // tests pass a JWT verifier
