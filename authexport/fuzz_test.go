package authexport

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"tensile.tools/auth/totp"
)

// FuzzParse checks that parse never panics on a decrypted file, and that
// what it accepts is whole: one header, an end line whose counts match
// the records, and only checked records.
func FuzzParse(f *testing.F) {
	golden, err := os.ReadFile(filepath.Join("testdata", "export_v1.jsonl"))
	if err != nil {
		f.Fatal(err)
	}
	f.Add(golden)
	lines := bytes.SplitAfter(golden, []byte("\n"))
	f.Add(bytes.Join(lines[:len(lines)-2], nil))
	f.Add(append(append([]byte{}, lines[0]...), lines[len(lines)-2]...))
	f.Add([]byte(`{"type":"header","format":"tensile-auth-export","version":1,"rp_id":"tensile.test"}` + "\n" + `{"type":"end"}` + "\n"))
	f.Add([]byte(`{"type":"header","format":"tensile-auth-export","version":2}`))
	f.Add([]byte("{}\n"))
	keys := totp.Keyring{Primary: "k", Keys: map[string][]byte{"k": bytes.Repeat([]byte{1}, 32)}}
	f.Fuzz(func(t *testing.T, plain []byte) {
		o := &ImportOptions{TOTPKeys: keys, RPID: "tensile.test", AcceptBcrypt: true}
		p, err := parse(bytes.NewReader(plain), o)
		if err != nil {
			return
		}
		if p.header.Format != Format || p.header.Version != Version {
			t.Fatalf("accepted header %+v", p.header)
		}
		c := Counts{Users: len(p.in.Users), Agents: len(p.in.Agents)}
		for i := range p.in.Users {
			u := &p.in.Users[i]
			if u.User == "" {
				t.Fatal("accepted a user without an ID")
			}
			if u.Email != nil {
				c.Emails++
			}
			if u.Password != nil {
				c.Passwords++
			}
			if u.TOTP != nil {
				c.TOTP++
				if _, err := totp.OpenSecret(keys, u.User, u.TOTP.Sealed); err != nil {
					t.Fatalf("a TOTP secret wasn't sealed for its user: %v", err)
				}
			}
			c.Passkeys += len(u.Credentials)
			c.RecoveryCodes += len(u.RecoveryCodes)
			c.Identities += len(u.Identities)
		}
		if c != p.counts {
			t.Fatalf("accepted counts %+v for records %+v", p.counts, c)
		}
	})
}
