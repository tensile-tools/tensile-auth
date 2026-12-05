package main

import (
	"encoding/json"
	"errors"
	"flag"
	"strings"
	"testing"

	"tensile.tools/auth/preset"
)

func TestPrintsAPresetsSettings(t *testing.T) {
	t.Parallel()
	var out, errs strings.Builder
	if err := run(nil, &out, &errs); err != nil || out.String() != preset.MustGet(preset.Default).Describe() {
		t.Fatalf("no arguments: %v\n%s", err, out.String())
	}
	out.Reset()
	if err := run([]string{"-json", "strict@1"}, &out, &errs); err != nil {
		t.Fatal(err)
	}
	var p preset.Preset
	if err := json.Unmarshal([]byte(out.String()), &p); err != nil || p.Name != preset.Strict || p.ASVS.Level != 2 { //nolint:musttag // see run.
		t.Fatalf("-json strict@1 = %+v, %v", p, err)
	}
	out.Reset()
	if err := run([]string{"-all"}, &out, &errs); err != nil {
		t.Fatal(err)
	}
	for _, n := range preset.Names() {
		if !strings.Contains(out.String(), string(n)+": ASVS Level") {
			t.Fatalf("-all doesn't print %s", n)
		}
	}
	for _, bad := range [][]string{{"standard@2"}, {"-all", "strict@1"}, {"a", "b"}} {
		if err := run(bad, &out, &errs); err == nil {
			t.Fatalf("run(%q) succeeded", bad)
		}
	}
	if err := run([]string{"-h"}, &out, &errs); !errors.Is(err, flag.ErrHelp) || !strings.Contains(errs.String(), "standard@1") {
		t.Fatalf("-h: %v, %q", err, errs.String())
	}
}
