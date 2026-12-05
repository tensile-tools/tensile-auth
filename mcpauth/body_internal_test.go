package mcpauth

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

// FuzzParseCalls checks that the strict body parser never panics, and that
// every body it accepts names the same tools under encoding/json's
// case-insensitive, last-key-wins reading as under its own exact reading
// (invariant 166).
func FuzzParseCalls(f *testing.F) {
	f.Add(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"a","arguments":{}}}`)
	f.Add(`[{"method":"tools/call","params":{"name":"a"}},{"method":"tools/list"}]`)
	f.Add(`{"method":"tools/call","Params":{"name":"a"},"params":{"name":"b"}}`)
	f.Add(`{"method":"tools/call","params":{"name":"a","name":"b"}}`)
	f.Fuzz(func(t *testing.T, body string) {
		calls, err := parseCalls([]byte(body))
		if err != nil {
			return
		}
		// Untagged on purpose: encoding/json's loose, case-insensitive
		// matching is the reading to compare against.
		var loose []struct {
			Method string
			Params struct{ Name string }
		}
		var one struct {
			Method string
			Params struct{ Name string }
		}
		if json.Unmarshal([]byte(body), &loose) != nil { //nolint:musttag // untagged on purpose
			if json.Unmarshal([]byte(body), &one) != nil { //nolint:musttag // untagged on purpose
				t.Fatalf("accepted %q, which encoding/json can't read", body)
			}
			loose = append(loose, one)
		}
		var names []string
		for _, m := range loose {
			if m.Method == "tools/call" {
				names = append(names, m.Params.Name)
			}
		}
		if len(names) != len(calls) {
			t.Fatalf("%q: %d calls, but encoding/json reads %v", body, len(calls), names)
		}
		for i := range calls {
			if calls[i].tool != names[i] {
				t.Fatalf("%q: call %d is %q, but encoding/json reads %q", body, i, calls[i].tool, names[i])
			}
		}
	})
}

func nested(levels int) string {
	return strings.Repeat("[", levels) + strings.Repeat("]", levels)
}

// TestDepthIsBounded checks that a body nested deeper than 64 levels is
// refused, quickly and without recursion, even near the size cap, and
// that the duplicate-key check still works inside nesting (invariant
// 166).
func TestDepthIsBounded(t *testing.T) {
	t.Parallel()
	if err := noDuplicateKeys([]byte(nested(maxDepth))); err != nil {
		t.Fatalf("%d levels: %v", maxDepth, err)
	}
	if err := noDuplicateKeys([]byte(nested(maxDepth + 1))); !errors.Is(err, errBody) {
		t.Fatalf("%d levels: err = %v, want errBody", maxDepth+1, err)
	}
	obj := strings.Repeat(`{"a":`, maxDepth) + "1" + strings.Repeat("}", maxDepth)
	if err := noDuplicateKeys([]byte(obj)); err != nil {
		t.Fatalf("%d nested objects: %v", maxDepth, err)
	}
	if err := noDuplicateKeys([]byte(`{"a":` + obj + `}`)); !errors.Is(err, errBody) {
		t.Fatal("65 nested objects accepted")
	}
	deepDup := strings.Repeat(`{"a":`, 10) + `{"k":1,"k":2}` + strings.Repeat("}", 10)
	if err := noDuplicateKeys([]byte(deepDup)); !errors.Is(err, errBody) {
		t.Fatal("a duplicate key at depth 11 was accepted")
	}
	if err := noDuplicateKeys([]byte(`{"a":[{"b":1},{"b":2}],"c":{"b":3}}`)); err != nil {
		t.Fatalf("the same key in sibling objects: %v", err)
	}
	huge := []byte(strings.Repeat("[", 4<<20))
	start := time.Now()
	if _, err := parseCalls(huge); !errors.Is(err, errBody) {
		t.Fatalf("4 MiB of '[': err = %v", err)
	}
	if d := time.Since(start); d > time.Second {
		t.Fatalf("refusing 4 MiB of '[' took %v", d)
	}
}

// FuzzNoDuplicateKeys checks that the walk never panics, accepts only
// bodies encoding/json can read, and never accepts one nested deeper than
// maxDepth (invariant 166).
func FuzzNoDuplicateKeys(f *testing.F) {
	f.Add(`{"a":[1,{"b":null}],"c":"d"}`)
	f.Add(`{"a":1,"a":2}`)
	f.Add(nested(maxDepth + 1))
	f.Add(`[1] 2`)
	f.Fuzz(func(t *testing.T, body string) {
		if noDuplicateKeys([]byte(body)) != nil {
			return
		}
		if !json.Valid([]byte(body)) {
			t.Fatalf("accepted %q, which isn't valid JSON", body)
		}
		dec := json.NewDecoder(strings.NewReader(body))
		dec.UseNumber()
		var v any
		if err := dec.Decode(&v); err != nil {
			t.Fatalf("accepted %q, which encoding/json can't decode: %v", body, err)
		}
		if depth(v) > maxDepth {
			t.Fatalf("accepted %q, deeper than %d", body, maxDepth)
		}
	})
}

func depth(v any) int {
	d := 0
	switch x := v.(type) {
	case map[string]any:
		for _, e := range x {
			d = max(d, depth(e))
		}
		return d + 1
	case []any:
		for _, e := range x {
			d = max(d, depth(e))
		}
		return d + 1
	}
	return 0
}
