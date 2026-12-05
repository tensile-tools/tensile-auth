// Command tensile-auth-preset prints what a preset expands to: every
// setting, the ASVS level it reaches, what it misses, and its deviations.
//
// To print the default preset, run:
//
//	go run ./cmd/tensile-auth-preset
//
// To print another, name it, for example strict@1. Add -json for the
// expansion as JSON, and -all to print every preset.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"tensile.tools/auth/preset"
)

func main() {
	if err := run(os.Args[1:], os.Stdout, os.Stderr); err != nil {
		if !errors.Is(err, flag.ErrHelp) {
			fmt.Fprintln(os.Stderr, "tensile-auth-preset:", err)
		}
		os.Exit(2)
	}
}

func run(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("tensile-auth-preset", flag.ContinueOnError)
	fs.SetOutput(stderr)
	asJSON := fs.Bool("json", false, "print the expansion as JSON")
	all := fs.Bool("all", false, "print every preset")
	fs.Usage = func() {
		fmt.Fprintf(stderr, "Usage: tensile-auth-preset [-json] [-all] [name]\n\nThe presets are %v; the default is %s.\n\n", preset.Names(), preset.Default)
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return err
	}
	names := []preset.Name{preset.Default}
	switch {
	case *all && fs.NArg() > 0:
		return errors.New("name a preset or use -all, not both")
	case *all:
		names = preset.Names()
	case fs.NArg() == 1:
		names = []preset.Name{preset.Name(fs.Arg(0))}
	case fs.NArg() > 1:
		return errors.New("name one preset")
	}
	var out []preset.Preset
	for _, n := range names {
		p, err := preset.Get(n)
		if err != nil {
			return err
		}
		out = append(out, p)
	}
	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if len(out) == 1 {
			return enc.Encode(out[0]) //nolint:musttag // auth.Policy has no tags; its field names are the JSON form.
		}
		return enc.Encode(out) //nolint:musttag // auth.Policy has no tags; its field names are the JSON form.
	}
	for i := range out {
		if i > 0 {
			fmt.Fprintln(stdout)
		}
		fmt.Fprint(stdout, out[i].Describe())
	}
	return nil
}
