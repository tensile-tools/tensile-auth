package server

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"text/tabwriter"
	"time"
)

// runKeys runs keys status, keys rotate KIND, and keys rewrap
// --new-master-key-file PATH.
func runKeys(ctx context.Context, e Env, args []string) error {
	if len(args) == 0 {
		return errors.New("keys needs a command: status, rotate KIND, rewrap --new-master-key-file PATH, or webhook-secret")
	}
	sub, kind, newKeyFile, args, err := parseKeysArgs(args)
	if err != nil {
		return err
	}
	cfg, err := loadConfig(e, args, modeServe)
	if err != nil {
		return err
	}
	master, err := parseMasterKey(cfg.MasterKey)
	if err != nil {
		return err
	}
	db, err := openDatabase(ctx, cfg.DatabaseURL, e.wait())
	if err != nil {
		return err
	}
	defer db.close()
	if s, err := db.schemas(ctx); err != nil || s.match() != nil {
		return errors.Join(err, errors.New("the database isn't migrated to this binary's schema: run tensile-auth-server migrate first"))
	}
	now := time.Now()
	switch sub {
	case "rotate":
		return keysRotate(ctx, e, db, master, kind, now)
	case "rewrap":
		return keysRewrap(ctx, e, db, master, newKeyFile, now)
	case "webhook-secret":
		ks, err := db.loadKeys(ctx, master)
		if err != nil {
			return err
		}
		// Newest first; during a rotation, give the app both.
		for _, s := range ks.webhookSecrets(now) {
			fmt.Fprintln(e.Stdout, formatWebhookSecret(s))
		}
		return nil
	}
	return keysStatus(ctx, e.Stdout, db, master, now)
}

func keysRotate(ctx context.Context, e Env, db *database, master []byte, kind string, now time.Time) error {
	k, err := db.rotateKey(ctx, master, kind, now)
	if err != nil {
		return err
	}
	fmt.Fprintf(e.Stdout, "Added %s key %s; it seals or signs from %s.\n", kind, k.id, k.activeAt.UTC().Format(time.RFC3339))
	if kind == kindTOTP || kind == kindOIDC {
		fmt.Fprintln(e.Stdout, "Restart every server before then, so each one loads it.")
	}
	return nil
}

func keysRewrap(ctx context.Context, e Env, db *database, master []byte, file string, now time.Time) error {
	b, err := e.ReadFile(file)
	if err != nil {
		return fmt.Errorf("reading --new-master-key-file: %w", err)
	}
	next, err := parseMasterKey(trimSecret(b))
	if err != nil {
		return fmt.Errorf("--new-master-key-file: %w", err)
	}
	n, err := db.rewrapKeys(ctx, master, next, now)
	if err != nil {
		return err
	}
	fmt.Fprintf(e.Stdout, "Rewrapped %d keys under the new master key. Set master_key to it and restart every server.\n", n)
	return nil
}

func parseKeysArgs(args []string) (sub, kind, newKeyFile string, rest []string, err error) {
	sub, rest = args[0], args[1:]
	switch sub {
	case "status", "webhook-secret":
	case "rotate":
		if len(rest) == 0 || strings.HasPrefix(rest[0], "-") {
			return "", "", "", nil, fmt.Errorf("keys rotate needs a kind: one of %s", strings.Join(rotatable, ", "))
		}
		kind, rest = rest[0], rest[1:]
		if !slices.Contains(rotatable, kind) {
			return "", "", "", nil, fmt.Errorf("unknown key kind %q: use one of %s", kind, strings.Join(rotatable, ", "))
		}
	case "rewrap":
		newKeyFile, rest = cutFlag(rest, "new-master-key-file")
		if newKeyFile == "" {
			return "", "", "", nil, errors.New("keys rewrap needs --new-master-key-file PATH, a file holding the new master key")
		}
	default:
		return "", "", "", nil, fmt.Errorf("unknown keys command %q: use status, rotate, rewrap, or webhook-secret", sub)
	}
	return sub, kind, newKeyFile, rest, nil
}

// cutFlag removes --name VALUE or --name=VALUE from args and returns the
// value.
func cutFlag(args []string, name string) (value string, rest []string) {
	for i := 0; i < len(args); i++ {
		a := strings.TrimLeft(args[i], "-")
		switch {
		case a == name && i+1 < len(args) && args[i] != a:
			value = args[i+1]
			i++
		case strings.HasPrefix(a, name+"=") && args[i] != a:
			value = strings.TrimPrefix(a, name+"=")
		default:
			rest = append(rest, args[i])
		}
	}
	return value, rest
}

func keysStatus(ctx context.Context, w io.Writer, db *database, master []byte, now time.Time) error {
	ks, err := db.loadKeys(ctx, master)
	if err != nil {
		return err
	}
	counts, err := db.totpCounts(ctx)
	if err != nil {
		return err
	}
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "KIND\tID\tSTATE\tACTIVE FROM\tRETIRED FROM\tSEALS")
	for _, kind := range rotatable {
		cur, _ := ks.current(kind, now)
		for i := range ks.keys {
			k := &ks.keys[i]
			if k.kind != kind {
				continue
			}
			retired, seals := "-", "-"
			if !k.retiredAt.IsZero() {
				retired = k.retiredAt.UTC().Format(time.RFC3339)
			}
			if kind == kindTOTP {
				seals = fmt.Sprintf("%d secrets", counts[k.id])
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n", k.kind, k.id, keyState(k, cur.id, now), k.activeAt.UTC().Format(time.RFC3339), retired, seals)
		}
	}
	return tw.Flush()
}

// keyState names what a key does at now.
func keyState(k *storedKey, current string, now time.Time) string {
	switch {
	case k.id == current:
		return "current"
	case now.Before(k.activeAt):
		return "next"
	case k.kind == kindCheckpoint:
		return "verifies"
	case k.kind == kindTOTP:
		return "opens"
	case k.live(now):
		return "previous"
	}
	return "retired"
}
