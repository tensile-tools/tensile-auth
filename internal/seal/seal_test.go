package seal_test

import (
	"bytes"
	"errors"
	"testing"

	"tensile.tools/auth/internal/seal"
)

func ring(primary string, ids ...string) seal.Keyring {
	k := seal.Keyring{Primary: primary, Keys: map[string][]byte{}}
	for i, id := range ids {
		k.Keys[id] = bytes.Repeat([]byte{byte(i + 1)}, seal.KeySize)
	}
	return k
}

func TestSealOpenRoundTripAndRotation(t *testing.T) {
	t.Parallel()
	old := ring("k1", "k1")
	blob, err := old.Seal([]byte("secret"), []byte("alice"))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(blob, []byte("secret")) {
		t.Fatal("plaintext appears in the sealed blob")
	}
	rotated := ring("k2", "k1", "k2")
	got, keyID, err := rotated.Open(blob, []byte("alice"))
	if err != nil || string(got) != "secret" || keyID != "k1" {
		t.Fatalf("Open after rotation = %q, %q, %v", got, keyID, err)
	}
	fresh, err := rotated.Seal(got, []byte("alice"))
	if err != nil {
		t.Fatal(err)
	}
	if _, keyID, err = rotated.Open(fresh, []byte("alice")); err != nil || keyID != "k2" {
		t.Fatalf("resealed blob opened with %q, %v; want k2", keyID, err)
	}
}

func TestSealedDataIsBoundToItsRow(t *testing.T) {
	t.Parallel()
	k := ring("k1", "k1", "k2")
	blob, err := k.Seal([]byte("secret"), []byte("alice"))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := k.Open(blob, []byte("bob")); !errors.Is(err, seal.ErrOpen) {
		t.Fatalf("opening with another row's data: err = %v, want ErrOpen", err)
	}
	swapped := bytes.Clone(blob)
	copy(swapped[2:4], "k2")
	if _, _, err := k.Open(swapped, []byte("alice")); !errors.Is(err, seal.ErrOpen) {
		t.Fatalf("opening with a swapped key ID: err = %v, want ErrOpen", err)
	}
	flipped := bytes.Clone(blob)
	flipped[len(flipped)-1] ^= 1
	if _, _, err := k.Open(flipped, []byte("alice")); !errors.Is(err, seal.ErrOpen) {
		t.Fatalf("opening a tampered blob: err = %v, want ErrOpen", err)
	}
	if _, _, err := ring("k9", "k9").Open(blob, []byte("alice")); !errors.Is(err, seal.ErrOpen) {
		t.Fatalf("opening without the key: err = %v, want ErrOpen", err)
	}
}

func TestValidate(t *testing.T) {
	t.Parallel()
	if err := ring("k1", "k1").Validate(); err != nil {
		t.Fatal(err)
	}
	bad := []seal.Keyring{
		{Primary: "missing", Keys: map[string][]byte{"k1": make([]byte, 32)}},
		{Primary: "k1", Keys: map[string][]byte{"k1": make([]byte, 16)}},
		{Primary: "", Keys: map[string][]byte{"": make([]byte, 32)}},
	}
	for i, k := range bad {
		if err := k.Validate(); !errors.Is(err, seal.ErrKeyring) {
			t.Errorf("case %d: err = %v, want ErrKeyring", i, err)
		}
	}
}

func FuzzOpen(f *testing.F) {
	k := ring("k1", "k1")
	blob, err := k.Seal([]byte("secret"), []byte("aad"))
	if err != nil {
		f.Fatal(err)
	}
	f.Add(blob)
	f.Add([]byte{})
	f.Add([]byte{1, 255})
	// Fuzzing runs in several processes, each sealing its own blob with a
	// random nonce, so compare plaintexts: the only thing ever sealed under
	// this key and aad is "secret", so anything else that opens is a forgery.
	f.Fuzz(func(t *testing.T, in []byte) {
		got, _, err := k.Open(in, []byte("aad"))
		if err == nil && string(got) != "secret" {
			t.Fatalf("Open accepted a forged blob: %x -> %q", in, got)
		}
	})
}
