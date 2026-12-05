package auth

import (
	"slices"
	"testing"
)

func FuzzNormalizeScopes(f *testing.F) {
	f.Add("read,write,read")
	f.Add("")
	f.Add("a,,b")
	f.Fuzz(func(t *testing.T, csv string) {
		in := splitCSV(csv)
		out, err := normalizeScopes(in)
		if err != nil {
			return
		}
		if !slices.IsSorted(out) || len(slices.Compact(slices.Clone(out))) != len(out) {
			t.Fatalf("normalizeScopes(%q) = %q, not sorted and unique", in, out)
		}
		again, err := normalizeScopes(out)
		if err != nil || !slices.Equal(again, out) {
			t.Fatalf("normalizeScopes is not idempotent: %q then %q (%v)", out, again, err)
		}
		if !isSubset(out, out) {
			t.Fatal("a set is not a subset of itself")
		}
		for i := range out {
			smaller := slices.Delete(slices.Clone(out), i, i+1)
			if !isSubset(smaller, out) || isSubset(out, smaller) {
				t.Fatalf("subset check wrong for %q vs %q", smaller, out)
			}
		}
	})
}

func splitCSV(s string) []string {
	if s == "" {
		return nil
	}
	var out []string
	start := 0
	for i := range len(s) {
		if s[i] == ',' {
			out = append(out, s[start:i])
			start = i + 1
		}
	}
	return append(out, s[start:])
}
