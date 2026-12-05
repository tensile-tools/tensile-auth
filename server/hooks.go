package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"regexp"
	"strings"
	"time"

	auth "tensile.tools/auth"
	"tensile.tools/auth/password"
)

// Limits on calls to the app's hooks and webhooks.
const (
	hookTimeout     = 2 * time.Second
	webhookTimeout  = 10 * time.Second
	maxOutbound     = 16
	maxHookResponse = 64 << 10
	maxHookScopes   = 64
)

// outbound bounds the server's calls to the app: at most 16 at once,
// shared by hooks and webhooks, so a slow app can't hold every
// goroutine.
type outbound struct {
	sem     chan struct{}
	client  *http.Client
	secrets func() [][]byte
	now     func() time.Time
}

func newOutbound(secrets func() [][]byte) *outbound {
	return &outbound{sem: make(chan struct{}, maxOutbound), client: &http.Client{}, secrets: secrets, now: time.Now}
}

// post sends a signed JSON body to url with msgID and returns the
// answer's status, headers, and at most 64 KiB of its body.
func (o *outbound) post(ctx context.Context, url, msgID string, body []byte, timeout time.Duration) (status int, header http.Header, answer []byte, err error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	select {
	case o.sem <- struct{}{}:
		defer func() { <-o.sem }()
	case <-ctx.Done():
		return 0, nil, nil, ctx.Err()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return 0, nil, nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	if serr := signWebhookAs(req.Header, msgID, body, o.secrets(), o.now()); serr != nil {
		return 0, nil, nil, serr
	}
	res, err := o.client.Do(req)
	if err != nil {
		return 0, nil, nil, err
	}
	defer res.Body.Close()
	b, err := io.ReadAll(io.LimitReader(res.Body, maxHookResponse))
	if err != nil {
		return 0, nil, nil, err
	}
	return res.StatusCode, res.Header, b, nil
}

// hooks calls the app's synchronous hooks at hooks.url: the sign-up hook,
// which decides each sign-up and may name the user, and the session
// scopes hook. Both fail closed.
type hooks struct {
	url string
	out *outbound
	svc *auth.Service
	// factors tells whether a user the app names already exists.
	factors factorStore
	log     *slog.Logger
}

// errHookFailed refuses a sign-up when the hook can't decide it: it
// timed out, failed, or answered without a valid signature. It answers
// 503, so the person tries again.
var errHookFailed = fmt.Errorf("the sign-up hook didn't answer with a signed decision: %w", auth.ErrQuotaUnavailable)

// call sends one hook and decodes its signed answer into out.
func (h *hooks) call(ctx context.Context, in, out any) error {
	body, err := json.Marshal(in)
	if err != nil {
		return err
	}
	id, err := newMessageID()
	if err != nil {
		return err
	}
	status, header, answer, err := h.out.post(ctx, h.url, id, body, hookTimeout)
	switch {
	case err != nil:
		return fmt.Errorf("the hook didn't answer: %w", err)
	case status != http.StatusOK:
		return fmt.Errorf("the hook answered %d", status)
	}
	if err := verifyWebhook(header, id, answer, h.out.secrets(), h.out.now()); err != nil {
		return err
	}
	return json.Unmarshal(answer, out)
}

func newMessageID() (string, error) {
	h := http.Header{}
	if err := signWebhook(h, nil, [][]byte{{0}}, time.Now()); err != nil {
		return "", err
	}
	return h.Get("Webhook-Id"), nil
}

type signUpHook struct {
	Type          string `json:"type"`
	Method        string `json:"method"`
	Name          string `json:"name,omitempty"`
	Email         string `json:"email,omitempty"`
	EmailVerified bool   `json:"email_verified,omitempty"`
}

type signUpAnswer struct {
	Allow  *bool  `json:"allow"`
	UserID string `json:"user_id"`
}

// hookUserID is what the app may name a user: 1 to 128 bytes of letters,
// digits, and . _ : @ -, so an ID is safe in logs, URLs, and headers.
var hookUserID = regexp.MustCompile(`^[A-Za-z0-9._:@-]{1,128}$`)

// signUp asks the hook about one sign-up. It returns the user ID to
// create, "" when the app refuses, or errHookFailed.
func (h *hooks) signUp(ctx context.Context, in signUpHook) (auth.UserID, error) {
	in.Type = "sign_up"
	var a signUpAnswer
	if err := h.call(ctx, in, &a); err != nil {
		h.log.LogAttrs(ctx, slog.LevelError, "the sign-up hook failed, so the sign-up was refused", slog.String("error", err.Error()))
		return "", errHookFailed
	}
	switch {
	case a.Allow == nil:
		h.log.LogAttrs(ctx, slog.LevelError, "the sign-up hook answered without allow, so the sign-up was refused")
		return "", errHookFailed
	case !*a.Allow:
		return "", nil
	case a.UserID == "":
		return newUserID()
	case !hookUserID.MatchString(a.UserID):
		h.log.LogAttrs(ctx, slog.LevelError, "the sign-up hook named a user ID that isn't 1 to 128 letters, digits, or . _ : @ -")
		return "", errHookFailed
	}
	u := auth.UserID(a.UserID)
	known, err := h.userKnown(ctx, u)
	switch {
	case err != nil:
		return "", err
	case known:
		// A sign-up never joins an account that exists: that would hand
		// the new passkey or password someone else's account.
		h.log.LogAttrs(ctx, slog.LevelError, "the sign-up hook named a user that already exists, so the sign-up was refused", slog.String("user", a.UserID))
		return "", errHookFailed
	}
	return u, nil
}

// userKnown reports whether the server knows anything of u: a session, an
// agent, an address, or a passkey.
func (h *hooks) userKnown(ctx context.Context, u auth.UserID) (bool, error) {
	sum, err := h.svc.User(ctx, u)
	switch {
	case err == nil && (sum.LiveSessions > 0 || sum.Agents > 0 || !sum.LastSeenAt.IsZero()):
		return true, nil
	case err != nil && !errors.Is(err, auth.ErrNotFound):
		return false, err
	}
	switch _, eerr := h.factors.EmailByUser(ctx, u); {
	case eerr == nil:
		return true, nil
	case !errors.Is(eerr, auth.ErrNotFound):
		return false, eerr
	}
	creds, err := h.factors.ListCredentials(ctx, u)
	if err != nil && !errors.Is(err, auth.ErrNotFound) {
		return false, err
	}
	return len(creds) > 0, nil
}

// passkeyUser is authroutes.Config.NewUser with the hook. A refusal
// answers 403 signup_rejected; a failed hook answers 503.
func (h *hooks) passkeyUser(r *http.Request, name string) (auth.UserID, error) {
	u, err := h.signUp(r.Context(), signUpHook{Method: "passkey", Name: name})
	if err == nil && u == "" {
		return "", auth.ErrSignupRejected
	}
	return u, err
}

// passwordUser is password.Config.NewUser with the hook. A refusal
// closes sign-up for that address, which the password package answers
// without telling the person whether the address has an account.
func (h *hooks) passwordUser(ctx context.Context, n password.NewUser) (auth.UserID, error) {
	return h.signUp(ctx, signUpHook{Method: "password", Email: n.Address, EmailVerified: n.Verified})
}

type scopesHook struct {
	Type string `json:"type"`
	User string `json:"user"`
}

type scopesAnswer struct {
	Scopes []string `json:"scopes"`
}

// scopes is authroutes.Config.Scopes with the hook. When the hook fails,
// the session gets no scopes, never the defaults: the app hasn't said
// what this person may do.
func (h *hooks) scopes(r *http.Request, u auth.UserID) []string {
	var a scopesAnswer
	if err := h.call(r.Context(), scopesHook{Type: "session_scopes", User: string(u)}, &a); err != nil {
		h.log.LogAttrs(r.Context(), slog.LevelError, "the session scopes hook failed, so the session has no scopes", slog.String("error", err.Error()))
		return nil
	}
	if len(a.Scopes) > maxHookScopes {
		h.log.LogAttrs(r.Context(), slog.LevelError, "the session scopes hook answered more than 64 scopes, so the session has none")
		return nil
	}
	for _, s := range a.Scopes {
		if s == "" || strings.ContainsAny(s, " \t\r\n") {
			h.log.LogAttrs(r.Context(), slog.LevelError, "the session scopes hook answered a scope with white space, so the session has none")
			return nil
		}
	}
	return a.Scopes
}
