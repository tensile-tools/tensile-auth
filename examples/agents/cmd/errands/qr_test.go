package main

import (
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
)

// TestQRMatchesTheElementsEncoder compares the Go port with modules that
// the elements' encoder, client/src/elements/qr.ts, produced for the same
// text, in testdata/qr.json.
func TestQRMatchesTheElementsEncoder(t *testing.T) {
	t.Parallel()
	raw, err := os.ReadFile("testdata/qr.json")
	if err != nil {
		t.Fatal(err)
	}
	var want map[string][]string
	if err = json.Unmarshal(raw, &want); err != nil {
		t.Fatal(err)
	}
	if len(want) < 5 {
		t.Fatalf("testdata/qr.json has %d codes", len(want))
	}
	for text, rows := range want {
		q, qerr := encodeQR(text)
		if qerr != nil {
			t.Fatalf("%q: %v", text, qerr)
		}
		if q.size != len(rows) {
			t.Fatalf("%q: size %d, want %d", text, q.size, len(rows))
		}
		for y, row := range q.dark {
			var b strings.Builder
			for _, on := range row {
				if on {
					b.WriteByte('1')
				} else {
					b.WriteByte('0')
				}
			}
			if b.String() != rows[y] {
				t.Fatalf("%q: row %d = %s, want %s", text, y, b.String(), rows[y])
			}
		}
	}
	if _, err = encodeQR(strings.Repeat("x", 500)); !errors.Is(err, errQRTooLong) {
		t.Fatalf("500 bytes: err = %v, want errQRTooLong", err)
	}
}

func TestQRDrawsTwoRowsALine(t *testing.T) {
	t.Parallel()
	q, err := encodeQR("https://errands.test/approve/apr_x")
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSuffix(q.terminal(), "\n"), "\n")
	if want := (q.size + 8 + 1) / 2; len(lines) != want {
		t.Fatalf("%d lines, want %d", len(lines), want)
	}
}
