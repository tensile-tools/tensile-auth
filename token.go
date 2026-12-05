package auth

import (
	"encoding/json"
	"log/slog"
)

// Token is a bearer secret returned when a session is created or rotated.
//
// A Token redacts itself everywhere it might leak by accident: fmt verbs,
// slog, and JSON or text marshaling all print only its prefix. Call
// [Token.Reveal] when you deliberately send it to the client.
type Token struct {
	secret string
	prefix string
}

const redacted = "REDACTED"

// Reveal returns the secret. It is the only way to read it.
func (t Token) Reveal() string { return t.secret }

// IsZero reports whether t is the zero Token.
func (t Token) IsZero() bool { return t.secret == "" }

// String returns the token prefix followed by "REDACTED".
func (t Token) String() string { return t.prefix + redacted }

// GoString implements fmt.GoStringer so %#v redacts too.
func (t Token) GoString() string { return "auth.Token(" + t.String() + ")" }

// LogValue implements slog.LogValuer.
func (t Token) LogValue() slog.Value { return slog.StringValue(t.String()) }

// MarshalText implements encoding.TextMarshaler with the redacted form.
func (t Token) MarshalText() ([]byte, error) { return []byte(t.String()), nil }

// MarshalJSON implements json.Marshaler with the redacted form.
func (t Token) MarshalJSON() ([]byte, error) { return json.Marshal(t.String()) }

func newToken(secret string, prefixLen int) Token {
	return Token{secret: secret, prefix: secret[:prefixLen]}
}
