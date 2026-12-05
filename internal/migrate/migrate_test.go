package migrate_test

import (
	"errors"
	"testing"
	"testing/fstest"

	"tensile.tools/auth/internal/migrate"
)

func TestLoadOrdersByVersion(t *testing.T) {
	t.Parallel()
	fsys := fstest.MapFS{
		"m/0002_more.sql":  {Data: []byte("two")},
		"m/0001_init.sql":  {Data: []byte("one")},
		"m/README.md":      {Data: []byte("ignored")},
		"m/sub/0003_x.sql": {Data: []byte("ignored: in a subdirectory")},
	}
	files, err := migrate.Load(fsys, "m")
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != 2 || files[0].Version != 1 || files[1].SQL != "two" {
		t.Fatalf("Load = %+v", files)
	}
}

func TestLoadRejectsBadSets(t *testing.T) {
	t.Parallel()
	cases := map[string]fstest.MapFS{
		"gap":       {"m/0001_a.sql": {}, "m/0003_c.sql": {}},
		"duplicate": {"m/0001_a.sql": {}, "m/0001_b.sql": {}},
		"no number": {"m/init.sql": {}},
		"short":     {"m/1_init.sql": {}},
		"zero":      {"m/0000_init.sql": {}},
	}
	for name, fsys := range cases {
		if _, err := migrate.Load(fsys, "m"); err == nil {
			t.Errorf("%s: Load succeeded", name)
		}
	}
	if _, err := migrate.Load(fstest.MapFS{"m/x_init.sql": {}}, "m"); !errors.Is(err, migrate.ErrBadName) {
		t.Errorf("bad name: err = %v, want ErrBadName", err)
	}
}
