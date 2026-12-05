package authexport_test

import (
	"bytes"
	"flag"
	"os"
	"path/filepath"
	"testing"
	"time"

	"filippo.io/age"

	"tensile.tools/auth/authexport"
	"tensile.tools/auth/memstore"
)

var update = flag.Bool("update", false, "rewrite the golden export")

// goldenOptions makes an export deterministic.
func goldenOptions(r age.Recipient) authexport.Options {
	return authexport.Options{
		Recipients: []age.Recipient{r}, RPID: rp.ID, Origins: []string{rp.Origin}, Store: "memory",
		LibraryVersion: "v0.0.0-golden", Now: func() time.Time { return t1 },
	}
}

// TestGoldenExport holds the format: a change to any line fails until
// Version is raised and a new golden file added.
func TestGoldenExport(t *testing.T) {
	t.Parallel()
	if authexport.Version != 1 {
		t.Fatalf("Version is %d: add testdata/export_v%d.jsonl and keep export_v1.jsonl importing", authexport.Version, authexport.Version)
	}
	path := filepath.Join("testdata", "export_v1.jsonl")
	keys := keyring(t, "a")
	id, r := recipient(t)
	o := goldenOptions(r)
	o.TOTPKeys = keys
	_, got := export(t, simpleStore(t, keys), o, id)
	if *update {
		if err := os.WriteFile(path, got, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("the export format changed. If that is intended, raise authexport.Version, add a golden file for it, and keep version 1 importing.\n got:\n%s\nwant:\n%s", got, want)
	}
	// The golden file imports, and its import exports the same file.
	st := memstore.New()
	o.TOTPKeys = keyring(t, "b")
	if _, err := importPlain(t, st, want, authexport.ImportOptions{TOTPKeys: o.TOTPKeys}); err != nil {
		t.Fatalf("Import of the golden file: %v", err)
	}
	if _, again := export(t, st, o, id); !bytes.Equal(again, want) {
		t.Fatalf("an import of the golden file exports:\n%s", again)
	}
}
