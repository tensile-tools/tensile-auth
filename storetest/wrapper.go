package storetest

import (
	"testing"

	auth "tensile.tools/auth"
)

// Optional is one optional store interface of the root package, with a
// check for it, for [RunWrapper].
type Optional struct {
	Name string
	Has  func(auth.Store) bool
}

func has[T any](s auth.Store) bool {
	_, ok := s.(T)
	return ok
}

// Optionals lists every optional store interface that the root package or
// a factor package checks for with a type assertion.
var Optionals = []Optional{
	{"auth.FactorStore", has[auth.FactorStore]},
	{"auth.DeviceStore", has[auth.DeviceStore]},
	{"auth.TransferStore", has[auth.TransferStore]},
	{"auth.EmailStore", has[auth.EmailStore]},
	{"auth.IdentityStore", has[auth.IdentityStore]},
	{"auth.SignupStore", has[auth.SignupStore]},
	{"auth.SignupSettingsStore", has[auth.SignupSettingsStore]},
}

// storeOnly hides every method of a store except those of auth.Store.
type storeOnly struct{ auth.Store }

// RunWrapper checks a store wrapper, such as a cache: wrap(inner) must
// implement each optional interface in [Optionals] exactly when inner
// does. It checks inner, and inner with every optional interface hidden.
// A wrapper that drops an interface turns off the features that need it,
// and one that claims an interface inner lacks fails at run time.
func RunWrapper(t *testing.T, inner auth.Store, wrap func(auth.Store) auth.Store) {
	t.Helper()
	for _, in := range []struct {
		name  string
		store auth.Store
	}{
		{"Inner", inner},
		{"StoreOnly", storeOnly{inner}},
	} {
		t.Run(in.name, func(t *testing.T) {
			CheckWrapper(t, in.store, wrap(in.store))
		})
	}
}

// CheckWrapper reports each optional interface in [Optionals] that
// wrapped and inner don't agree on.
func CheckWrapper(t *testing.T, inner, wrapped auth.Store) {
	t.Helper()
	for _, o := range Optionals {
		if want, got := o.Has(inner), o.Has(wrapped); got != want {
			t.Errorf("%s: wrapper (%T) implements it: %v; wrapped store (%T): %v", o.Name, wrapped, got, inner, want)
		}
	}
}
