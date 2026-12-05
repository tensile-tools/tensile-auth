package cachestore

import (
	"testing"

	"tensile.tools/auth/memstore"
	"tensile.tools/auth/storetest"
)

// Every generated combination implements exactly the optional interfaces
// of its mask. storetest.Optionals lists them in the order of the fields
// of parts, which is the order of the mask's bits.
func TestEveryCombinationHasExactlyItsInterfaces(t *testing.T) {
	t.Parallel()
	c := &cache{Store: memstore.New()}
	p, all := split(c.Store)
	if n := len(storetest.Optionals); len(combos) != 1<<n {
		t.Fatalf("%d combinations for %d optional interfaces", len(combos), n)
	}
	if want := len(combos) - 1; all != want {
		t.Fatalf("memstore's mask = %07b, want %07b", all, want)
	}
	for mask, build := range combos {
		s := build(c, &p)
		for i, o := range storetest.Optionals {
			if want := mask&(1<<i) != 0; o.Has(s) != want {
				t.Errorf("mask %07b (%T): implements %s: %v, want %v", mask, s, o.Name, !want, want)
			}
		}
	}
}
