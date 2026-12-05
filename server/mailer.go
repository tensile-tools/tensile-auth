package server

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/mail"
	"net/smtp"
	"net/url"
	"strconv"
	"strings"
	"time"

	"tensile.tools/auth/password"
)

// Mail delivery limits.
const (
	mailTimeout      = 10 * time.Second
	maxMailResponse  = 64 << 10
	webhookIDPrefix  = "msg_"
	webhookSecretPfx = "whsec_"
)

// newMailer returns the mailer passwords.mailer_url names: SMTP with
// smtp:// (STARTTLS, required outside loopback) or smtps:// (TLS from the
// first byte), or a signed HTTPS webhook that the app answers by sending
// the message. secrets returns the webhook signing secrets, newest first.
func newMailer(raw, rpID string, secrets func() [][]byte) (password.Mailer, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, errors.New("passwords.mailer_url isn't a URL")
	}
	switch u.Scheme {
	case "smtp", "smtps":
		return newSMTPMailer(u, rpID)
	case "https", "http":
		return &webhookMailer{url: u.String(), secrets: secrets, client: &http.Client{Timeout: mailTimeout}}, nil
	}
	return nil, fmt.Errorf("passwords.mailer_url scheme %q isn't smtp, smtps, or https", u.Scheme)
}

// smtpMailer sends each message as one plain-text email.
type smtpMailer struct {
	addr     string // host:port
	host     string
	implicit bool // smtps://
	auth     smtp.Auth
	from     mail.Address
}

// newSMTPMailer reads smtp[s]://user:password@host[:port]?from=Name <a@b>.
// The sender defaults to no-reply@ the relying party ID.
func newSMTPMailer(u *url.URL, rpID string) (*smtpMailer, error) {
	m := &smtpMailer{host: u.Hostname(), implicit: u.Scheme == "smtps"}
	port := u.Port()
	if port == "" {
		port = "587"
		if m.implicit {
			port = "465"
		}
	}
	m.addr = net.JoinHostPort(m.host, port)
	if u.User != nil {
		pass, _ := u.User.Password()
		m.auth = smtp.PlainAuth("", u.User.Username(), pass, m.host)
	}
	from := u.Query().Get("from")
	if from == "" {
		from = "no-reply@" + rpID
	}
	addr, err := mail.ParseAddress(from)
	if err != nil {
		return nil, errors.New("passwords.mailer_url: the from parameter isn't an email address")
	}
	m.from = *addr
	return m, nil
}

// Send implements password.Mailer.
func (m *smtpMailer) Send(ctx context.Context, msg password.Message) error {
	to, err := mail.ParseAddress(msg.To)
	if err != nil {
		return fmt.Errorf("mailer: the recipient isn't an email address: %w", err)
	}
	subject, body := renderMail(&msg)
	ctx, cancel := context.WithTimeout(ctx, mailTimeout)
	defer cancel()
	conn, err := m.dial(ctx)
	if err != nil {
		return err
	}
	c, err := smtp.NewClient(conn, m.host)
	if err != nil {
		return errors.Join(fmt.Errorf("mailer: %w", err), conn.Close())
	}
	defer c.Close()
	if serr := m.session(c, to.Address, formatMail(m.from, *to, subject, body)); serr != nil {
		return serr
	}
	return c.Quit()
}

// session runs one SMTP transaction on c.
func (m *smtpMailer) session(c *smtp.Client, to string, data []byte) error {
	if !m.implicit {
		if ok, _ := c.Extension("STARTTLS"); ok {
			if err := c.StartTLS(&tls.Config{ServerName: m.host, MinVersion: tls.VersionTLS12}); err != nil {
				return fmt.Errorf("mailer: STARTTLS: %w", err)
			}
		} else if !isLoopback(m.host) {
			return errors.New("mailer: the SMTP server doesn't offer STARTTLS; use smtps:// or a server that does")
		}
	}
	if m.auth != nil {
		if err := c.Auth(m.auth); err != nil {
			return fmt.Errorf("mailer: authenticating: %w", err)
		}
	}
	if err := c.Mail(m.from.Address); err != nil {
		return fmt.Errorf("mailer: MAIL FROM: %w", err)
	}
	if err := c.Rcpt(to); err != nil {
		return fmt.Errorf("mailer: RCPT TO: %w", err)
	}
	w, err := c.Data()
	if err != nil {
		return fmt.Errorf("mailer: DATA: %w", err)
	}
	if _, err := w.Write(data); err != nil {
		return errors.Join(fmt.Errorf("mailer: writing: %w", err), w.Close())
	}
	if err := w.Close(); err != nil {
		return fmt.Errorf("mailer: sending: %w", err)
	}
	return nil
}

func (m *smtpMailer) dial(ctx context.Context) (net.Conn, error) {
	var d net.Dialer
	conn, err := d.DialContext(ctx, "tcp", m.addr)
	if err != nil {
		return nil, fmt.Errorf("mailer: connecting to %s: %w", m.addr, err)
	}
	if deadline, ok := ctx.Deadline(); ok {
		if err := conn.SetDeadline(deadline); err != nil {
			return nil, errors.Join(err, conn.Close())
		}
	}
	if !m.implicit {
		return conn, nil
	}
	tc := tls.Client(conn, &tls.Config{ServerName: m.host, MinVersion: tls.VersionTLS12})
	if err := tc.HandshakeContext(ctx); err != nil {
		return nil, errors.Join(fmt.Errorf("mailer: TLS: %w", err), conn.Close())
	}
	return tc, nil
}

// formatMail writes an RFC 5322 message with a plain-text body.
func formatMail(from, to mail.Address, subject, body string) []byte {
	var b bytes.Buffer
	fmt.Fprintf(&b, "From: %s\r\nTo: %s\r\nSubject: %s\r\nDate: %s\r\n", from.String(), to.String(),
		mime.QEncoding.Encode("utf-8", subject), time.Now().UTC().Format(time.RFC1123Z))
	b.WriteString("MIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\n")
	b.WriteString(strings.ReplaceAll(strings.ReplaceAll(body, "\r\n", "\n"), "\n", "\r\n"))
	return b.Bytes()
}

// renderMail returns a subject and a plain-text body for msg. Apps that
// want their own wording use the webhook mailer.
func renderMail(msg *password.Message) (subject, body string) {
	var b strings.Builder
	subject = mailSubjects[msg.Kind]
	if subject == "" {
		subject = "About your account"
	}
	b.WriteString(mailLines[msg.Kind])
	b.WriteString("\n")
	if msg.Other != "" {
		fmt.Fprintf(&b, "\nThe other address: %s\n", msg.Other)
	}
	if !msg.Code.IsZero() {
		fmt.Fprintf(&b, "\nYour code: %s\n%s %s\n", msg.Code.Reveal(), msg.CodePurpose(), password.NeverShare)
	}
	if !msg.Link.IsZero() {
		fmt.Fprintf(&b, "\nOpen this link: %s\n", msg.Link.Reveal())
	}
	if v := msg.ValidFor(); v != "" {
		fmt.Fprintf(&b, "\nIt works for %s.\n", v)
	}
	b.WriteString("\nIf you didn't ask for this, you can ignore this message.\n")
	return subject, b.String()
}

var mailSubjects = map[password.MessageKind]string{
	password.MessageVerify:            "Confirm your email address",
	password.MessageConfirmSignUp:     "Confirm your email address",
	password.MessageAccountExists:     "You already have an account",
	password.MessageSignUpClosed:      "Sign-up is closed",
	password.MessageReset:             "Reset your password",
	password.MessageResetUnverified:   "Reset your password",
	password.MessageResetNoPassword:   "Your account has no password",
	password.MessageNoAccount:         "No account uses this address",
	password.MessageConfirmAdd:        "Confirm your email address",
	password.MessageConfirmChange:     "Confirm your new email address",
	password.MessageAddressInUse:      "This address is already in use",
	password.MessageChangeRequested:   "Your email address is changing",
	password.MessageEmailChanged:      "Your email address changed",
	password.MessagePasswordChanged:   "Your password changed",
	password.MessagePasswordResetDone: "Your password was reset",
	password.MessagePasswordAdded:     "A password was added to your account",
	password.MessagePasswordRemoved:   "Your password was removed",
}

var mailLines = map[password.MessageKind]string{
	password.MessageVerify:            "Confirm this email address for your account.",
	password.MessageConfirmSignUp:     "Confirm this email address to finish signing up.",
	password.MessageAccountExists:     "Someone tried to sign up with this address, which already has an account. Sign in instead.",
	password.MessageSignUpClosed:      "Someone tried to sign up with this address, but sign-up is closed.",
	password.MessageReset:             "Use this to reset your password.",
	password.MessageResetUnverified:   "Someone asked to reset the password of an account whose address isn't confirmed yet.",
	password.MessageResetNoPassword:   "Someone asked to reset your password, but your account signs in with a passkey and has no password.",
	password.MessageNoAccount:         "Someone asked to reset a password for this address, but no account uses it.",
	password.MessageConfirmAdd:        "Confirm this address to add a password to your account.",
	password.MessageConfirmChange:     "Confirm this address to make it your account's email address.",
	password.MessageAddressInUse:      "Someone tried to move an account to this address, which another account uses.",
	password.MessageChangeRequested:   "Someone asked to change your account's email address.",
	password.MessageEmailChanged:      "Your account's email address changed.",
	password.MessagePasswordChanged:   "Your password changed.",
	password.MessagePasswordResetDone: "Your password was reset.",
	password.MessagePasswordAdded:     "A password was added to your account.",
	password.MessagePasswordRemoved:   "The password was removed from your account.",
}

// webhookMailer posts each message as JSON, signed with the Standard
// Webhooks scheme, and expects a 2xx answer once the app has sent it.
type webhookMailer struct {
	url     string
	secrets func() [][]byte
	client  *http.Client
}

// mailEvent is the body the webhook mailer posts.
type mailEvent struct {
	Type        string    `json:"type"` // "email"
	Kind        string    `json:"kind"`
	To          string    `json:"to"`
	User        string    `json:"user,omitempty"`
	Other       string    `json:"other,omitempty"`
	Code        string    `json:"code,omitempty"`
	CodePurpose string    `json:"code_purpose,omitempty"`
	Link        string    `json:"link,omitempty"`
	ExpiresAt   time.Time `json:"expires_at,omitzero"`
	ValidFor    string    `json:"valid_for,omitempty"`
	Subject     string    `json:"subject"`
	Text        string    `json:"text"`
}

// Send implements password.Mailer.
func (m *webhookMailer) Send(ctx context.Context, msg password.Message) error {
	subject, text := renderMail(&msg)
	ev := mailEvent{
		Type: "email", Kind: string(msg.Kind), To: msg.To, User: string(msg.User), Other: msg.Other,
		Code: msg.Code.Reveal(), CodePurpose: msg.CodePurpose(), Link: msg.Link.Reveal(),
		ExpiresAt: msg.ExpiresAt, ValidFor: msg.ValidFor(), Subject: subject, Text: text,
	}
	body, err := json.Marshal(ev)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, m.url, bytes.NewReader(body))
	if err != nil {
		return err
	}
	if serr := signWebhook(req.Header, body, m.secrets(), time.Now()); serr != nil {
		return serr
	}
	req.Header.Set("Content-Type", "application/json")
	res, err := m.client.Do(req)
	if err != nil {
		return fmt.Errorf("mailer: the webhook didn't answer: %w", err)
	}
	defer res.Body.Close()
	if _, err := io.Copy(io.Discard, io.LimitReader(res.Body, maxMailResponse)); err != nil {
		return err
	}
	if res.StatusCode < 200 || res.StatusCode > 299 {
		return fmt.Errorf("mailer: the webhook answered %d", res.StatusCode)
	}
	return nil
}

// signWebhook sets the Standard Webhooks headers with a fresh message
// ID: webhook-id, webhook-timestamp, and webhook-signature with one v1
// signature per secret, so an app that holds either secret verifies it
// during a rotation.
func signWebhook(h http.Header, body []byte, secrets [][]byte, now time.Time) error {
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		return err
	}
	return signWebhookAs(h, webhookIDPrefix+hex.EncodeToString(id[:]), body, secrets, now)
}

// signWebhookAs signs with a given message ID, which stays the same on
// every delivery of one event, so the app can drop duplicates.
func signWebhookAs(h http.Header, msgID string, body []byte, secrets [][]byte, now time.Time) error {
	if len(secrets) == 0 {
		return errors.New("no webhook signing secret")
	}
	ts := strconv.FormatInt(now.Unix(), 10)
	sigs := make([]string, 0, len(secrets))
	for _, s := range secrets {
		sigs = append(sigs, "v1,"+base64.StdEncoding.EncodeToString(webhookMAC(s, msgID, ts, body)))
	}
	h.Set("Webhook-Id", msgID)
	h.Set("Webhook-Timestamp", ts)
	h.Set("Webhook-Signature", strings.Join(sigs, " "))
	return nil
}

func webhookMAC(secret []byte, msgID, ts string, body []byte) []byte {
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(msgID + "." + ts + "."))
	mac.Write(body)
	return mac.Sum(nil)
}

// webhookTolerance is how far a signed timestamp may be from now.
const webhookTolerance = 5 * time.Minute

// verifyWebhook checks Standard Webhooks headers on a hook's answer: the
// message ID must be the request's, the timestamp within 5 minutes of
// now, and one v1 signature must match one of secrets.
func verifyWebhook(h http.Header, wantID string, body []byte, secrets [][]byte, now time.Time) error {
	id, ts := h.Get("Webhook-Id"), h.Get("Webhook-Timestamp")
	if id == "" || id != wantID {
		return errors.New("the answer's webhook-id isn't the request's")
	}
	sec, err := strconv.ParseInt(ts, 10, 64)
	if err != nil || len(ts) > 12 {
		return errors.New("the answer's webhook-timestamp isn't a number of seconds")
	}
	if d := now.Sub(time.Unix(sec, 0)); d > webhookTolerance || d < -webhookTolerance {
		return errors.New("the answer's webhook-timestamp is more than 5 minutes from now")
	}
	for sig := range strings.FieldsSeq(h.Get("Webhook-Signature")) {
		v, b64, ok := strings.Cut(sig, ",")
		if !ok || v != "v1" {
			continue
		}
		got, err := base64.StdEncoding.DecodeString(b64)
		if err != nil {
			continue
		}
		for _, s := range secrets {
			if hmac.Equal(got, webhookMAC(s, id, ts, body)) {
				return nil
			}
		}
	}
	return errors.New("the answer isn't signed with a live webhook secret")
}

// formatWebhookSecret writes a secret the way Standard Webhooks libraries
// read it: whsec_ and standard base64.
func formatWebhookSecret(s []byte) string {
	return webhookSecretPfx + base64.StdEncoding.EncodeToString(s)
}
