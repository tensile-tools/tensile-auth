package auth

import (
	"encoding/hex"
	"reflect"
	"testing"
	"time"
)

// TestChainHashCoversEveryField fails if a field the store keeps is left
// out of the chain hash, which would let someone change it unnoticed.
func TestChainHashCoversEveryField(t *testing.T) {
	t.Parallel()
	at := time.Date(2026, 11, 14, 9, 0, 0, 0, time.UTC)
	ev := Event{
		Seq: 7, Kind: EventFactorRejected, At: at, User: "u", Agent: "a", Session: "s", Parent: "p",
		Count: 2, Factor: "f", Methods: []Method{MethodPasskey}, Action: "act", Reason: "r", Client: "c",
		Until: at.Add(time.Second), Source: "https://example.com/leak", Actor: Actor{User: "au", Agent: "aa", Session: "as"},
	}
	base := chainHash([32]byte{}, 1, &ev)
	if chainHash([32]byte{1}, 1, &ev) == base || chainHash([32]byte{}, 2, &ev) == base {
		t.Fatal("the hash doesn't cover the previous hash or the position")
	}
	typ := reflect.TypeFor[Event]()
	for i := range typ.NumField() {
		f := typ.Field(i)
		if f.Name == "Pos" || f.Name == "Hash" {
			continue // the chain's own output
		}
		fields := []int{-1}
		if f.Type.Kind() == reflect.Struct && f.Type != reflect.TypeFor[time.Time]() {
			fields = fields[:0]
			for j := range f.Type.NumField() {
				fields = append(fields, j)
			}
		}
		for _, j := range fields {
			changed := ev
			changed.Methods = append([]Method(nil), ev.Methods...)
			v, name := reflect.ValueOf(&changed).Elem().Field(i), f.Name
			if j >= 0 {
				v, name = v.Field(j), name+"."+f.Type.Field(j).Name
			}
			if !mutate(v) {
				t.Fatalf("field %s has kind %s; teach this test and chainHash about it", name, v.Kind())
			}
			if chainHash([32]byte{}, 1, &changed) == base {
				t.Errorf("changing %s doesn't change the chain hash", name)
			}
		}
	}
	noSource := ev
	noSource.Source = ""
	if ev.Source == "" || chainHash([32]byte{}, 1, &noSource) == base {
		t.Error("removing the source doesn't change the chain hash")
	}
	noActor := ev
	noActor.Actor = Actor{}
	if chainHash([32]byte{}, 1, &noActor) == base {
		t.Error("removing the actor doesn't change the chain hash")
	}
}

// TestChainHashOfEventsWithoutNewerFields keeps the hash of an event
// without a source or an actor what it was in the chain's first version,
// so chains sealed then still verify.
func TestChainHashOfEventsWithoutNewerFields(t *testing.T) {
	t.Parallel()
	ev := Event{Seq: 1, Kind: EventSessionStarted, At: time.Date(2026, 11, 14, 9, 0, 0, 0, time.UTC), User: "u", Session: "s"}
	const want = "d636ada187255d0262aa12ab360b1be8c9c01f7b9ea9d17bcdbe1361e1ed5c5c" // computed by #23's chainHash
	if got := chainHash([32]byte{}, 1, &ev); hex.EncodeToString(got[:]) != want {
		t.Fatalf("chain hash = %x, want %s", got, want)
	}
}

// mutate changes v in place and reports whether it knows v's kind.
func mutate(v reflect.Value) bool {
	if t, ok := v.Interface().(time.Time); ok {
		v.Set(reflect.ValueOf(t.Add(time.Microsecond)))
		return true
	}
	if m, ok := v.Interface().([]Method); ok {
		v.Set(reflect.ValueOf(append(m, MethodTOTP)))
		return true
	}
	if v.Kind() == reflect.String {
		v.SetString(v.String() + "x")
		return true
	}
	if v.CanInt() {
		v.SetInt(v.Int() + 1)
		return true
	}
	return false
}
