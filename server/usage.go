package server

import (
	"fmt"
	"strings"
)

// isHelpFlag reports whether arg is a flag that asks for help.
func isHelpFlag(arg string) bool {
	switch arg {
	case "-h", "-help", "--h", "--help":
		return true
	}
	return false
}

// wantsHelp reports whether args ask for help: a help flag anywhere
// before the "--" that ends the flags.
func wantsHelp(args []string) bool {
	for _, a := range args {
		if a == "--" {
			return false
		}
		if isHelpFlag(a) {
			return true
		}
	}
	return false
}

// commandUsage returns the usage text of the command name: its entry in
// usage, then every configuration flag, because every command reads the
// configuration.
func commandUsage(name string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Usage: tensile-auth-server %s [flags]\n\n", name)
	b.WriteString(commandEntry(name))
	b.WriteString("\nConfiguration flags (each one overrides the file and the environment):\n")
	b.WriteString("  --config FILE\n")
	for _, k := range keys() {
		if k.secret {
			fmt.Fprintf(&b, "  --%s FILE\n", k.flag())
		} else {
			fmt.Fprintf(&b, "  --%s VALUE\n", k.flag())
		}
	}
	b.WriteString("\nSee docs/server.md for what each setting does.\n")
	return b.String()
}

// commandEntry returns the lines of usage that describe the command
// name: the line that starts with it and the indented lines after it.
func commandEntry(name string) string {
	var b strings.Builder
	in := false
	for line := range strings.Lines(usage) {
		switch {
		case strings.HasPrefix(line, "  "+name+" "):
			in = true
		case in && !strings.HasPrefix(line, "     "):
			return b.String()
		}
		if in {
			b.WriteString(line)
		}
	}
	return b.String()
}
