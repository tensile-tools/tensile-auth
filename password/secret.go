package password

import (
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
)

const redacted = "[REDACTED]"

// Secret holds a code that a message carries. It redacts itself under
// every fmt verb, slog, JSON, and text, so a code never reaches a log by
// accident. Reveal returns the code.
type Secret struct{ s string }

// Reveal returns the code, to put in the message.
func (s Secret) Reveal() string { return s.s }

// IsZero reports whether s holds no code, as in a notice.
func (s Secret) IsZero() bool { return s.s == "" }

// String returns "[REDACTED]".
func (Secret) String() string { return redacted }

// GoString returns a redacted form for %#v.
func (Secret) GoString() string { return "password.Secret(" + redacted + ")" }

// Format writes the redacted form for every verb.
func (Secret) Format(f fmt.State, _ rune) {
	if _, err := io.WriteString(f, redacted); err != nil {
		return
	}
}

// LogValue implements slog.LogValuer.
func (Secret) LogValue() slog.Value { return slog.StringValue(redacted) }

// MarshalText implements encoding.TextMarshaler with the redacted form.
func (Secret) MarshalText() ([]byte, error) { return []byte(redacted), nil }

// MarshalJSON implements json.Marshaler with the redacted form.
func (Secret) MarshalJSON() ([]byte, error) { return json.Marshal(redacted) }
