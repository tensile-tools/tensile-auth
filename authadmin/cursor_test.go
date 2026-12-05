package authadmin

import "testing"

// FuzzCursor checks that decoding never panics, that every cursor the API
// issues decodes back to its route and value, and that a cursor decodes for
// at most one route.
func FuzzCursor(f *testing.F) {
	f.Add(encodeCursor(cursorUsers, "u1"))
	f.Add(encodeCursor(cursorEventsDesc, "42"))
	f.Add("not-base64!")
	f.Add("")
	f.Fuzz(func(t *testing.T, c string) {
		route, value, err := decodeCursor(c)
		if err == nil {
			if value == "" {
				t.Fatalf("decodeCursor(%q) accepted an empty value", c)
			}
			if again, aerr := cursorFor(encodeCursor(route, value), route); aerr != nil || again != value {
				t.Fatalf("round trip of %q:%q = %q, %v", route, value, again, aerr)
			}
		}
		matched := 0
		for _, r := range []string{cursorUsers, cursorAgents, cursorEventsAsc, cursorEventsDesc} {
			if v, err := cursorFor(c, r); err == nil && v != "" {
				matched++
			}
		}
		if matched > 1 {
			t.Fatalf("cursor %q decodes for %d routes", c, matched)
		}
		if seq, err := seqCursor(value); err == nil && seq <= 0 {
			t.Fatalf("seqCursor(%q) = %d", value, seq)
		}
	})
}
