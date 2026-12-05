package server

import (
	"bufio"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"tensile.tools/auth/password"
)

// fakeSMTP is a minimal SMTP server on loopback that keeps each message.
type fakeSMTP struct {
	ln   net.Listener
	mu   sync.Mutex
	data []string
	cmds []string
}

func newFakeSMTP(t *testing.T) *fakeSMTP {
	t.Helper()
	var lc net.ListenConfig
	ln, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeSMTP{ln: ln}
	t.Cleanup(func() { ln.Close() })
	go f.serve()
	return f
}

func (f *fakeSMTP) serve() {
	for {
		c, err := f.ln.Accept()
		if err != nil {
			return
		}
		go f.session(c)
	}
}

func (f *fakeSMTP) session(c net.Conn) {
	defer c.Close()
	r := bufio.NewReader(c)
	say := func(s string) {
		if _, err := c.Write([]byte(s + "\r\n")); err != nil {
			return
		}
	}
	say("220 fake ESMTP")
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		cmd := strings.TrimSpace(line)
		f.mu.Lock()
		f.cmds = append(f.cmds, cmd)
		f.mu.Unlock()
		switch verb := strings.ToUpper(strings.SplitN(cmd, " ", 2)[0]); verb {
		case "EHLO", "HELO":
			say("250-fake\r\n250 AUTH PLAIN")
		case "AUTH":
			say("235 ok")
		case "MAIL", "RCPT", "RSET", "NOOP":
			say("250 ok")
		case "DATA":
			say("354 go on")
			var b strings.Builder
			for {
				l, err := r.ReadString('\n')
				if err != nil || l == ".\r\n" {
					break
				}
				b.WriteString(l)
			}
			f.mu.Lock()
			f.data = append(f.data, b.String())
			f.mu.Unlock()
			say("250 queued")
		case "QUIT":
			say("221 bye")
			return
		default:
			say("502 no")
		}
	}
}

func TestSMTPMailerSendsTheMessage(t *testing.T) {
	t.Parallel()
	f := newFakeSMTP(t)
	m, err := newMailer("smtp://mail:secret@"+f.ln.Addr().String()+"?from=Example%20%3Cauth%40example.com%3E", "example.com", nil)
	if err != nil {
		t.Fatal(err)
	}
	msg := password.Message{Kind: password.MessageVerify, To: "ada@example.com", ExpiresAt: time.Now().Add(time.Hour)}
	if err := m.Send(t.Context(), msg); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.data) != 1 || !strings.Contains(f.data[0], "Subject: Confirm your email address") || !strings.Contains(f.data[0], "To: <ada@example.com>") {
		t.Errorf("message: %q", f.data)
	}
	if !strings.Contains(strings.Join(f.cmds, "\n"), "MAIL FROM:<auth@example.com>") {
		t.Errorf("commands: %q", f.cmds)
	}
}

func TestSMTPWithoutSTARTTLSIsRefusedOutsideLoopback(t *testing.T) {
	t.Parallel()
	f := newFakeSMTP(t)
	m, err := newMailer("smtp://"+f.ln.Addr().String(), "example.com", nil)
	if err != nil {
		t.Fatal(err)
	}
	sm, ok := m.(*smtpMailer)
	if !ok {
		t.Fatal("not SMTP")
	}
	sm.host = "mail.example.com" // as if the server weren't on loopback
	err = sm.Send(t.Context(), password.Message{Kind: password.MessageVerify, To: "ada@example.com"})
	if err == nil || !strings.Contains(err.Error(), "STARTTLS") {
		t.Errorf("err = %v", err)
	}
}

func TestWebhookMailerFailsOnARefusal(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusBadGateway) }))
	t.Cleanup(srv.Close)
	m, err := newMailer(srv.URL, "example.com", func() [][]byte { return [][]byte{[]byte("0123456789abcdef0123456789abcdef")} })
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Send(t.Context(), password.Message{Kind: password.MessageVerify, To: "ada@example.com"}); err == nil || !strings.Contains(err.Error(), "502") {
		t.Errorf("err = %v", err)
	}
}
