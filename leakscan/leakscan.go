// Package leakscan revokes session tokens that a secret scanner finds in
// public, such as in a commit, a package, or a log.
//
// [Handler] receives alerts in the format of GitHub's secret-scanning
// partner program: a POST whose body is a JSON array of matches, signed
// with ECDSA P-256 over SHA-256. It verifies the signature against
// GitHub's published keys, revokes each reported token that belongs to a
// session with [auth.Service.RevokeLeaked], which also revokes every
// session delegated from it and records a token_leaked event, and answers
// with a true_positive or false_positive label for each token.
//
// The handler rejects requests that are unsigned, signed with an unknown
// or wrong key, altered after signing, or replayed. It bounds the body
// size and the number of tokens per request, asks the service's limiter
// before it does any work, and records every rejected request in the
// audit log. Put [auth.WithClient] in the request context, for example the
// client IP address, so the limiter and the audit log can tell clients
// apart.
//
// See docs/design/leakscan.md for the design and for how to register the
// endpoint with GitHub.
package leakscan

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	auth "tensile.tools/auth"
)

// Request headers that carry the signature.
const (
	HeaderKeyID     = "Github-Public-Key-Identifier"
	HeaderSignature = "Github-Public-Key-Signature"
)

// Action names alert requests for the limiter and the audit log.
const Action = "leakscan.alert"

// Reasons recorded with rejected alert requests.
const (
	// ReasonSignatureInvalid is a request without a valid signature from
	// a current key.
	ReasonSignatureInvalid auth.Reason = "signature_invalid"
	// ReasonReplayed is a request whose signature the handler already saw
	// within Limits.ReplayWindow.
	ReasonReplayed auth.Reason = "alert_replayed"
	// ReasonTooLarge is a request whose body exceeds Limits.MaxBody.
	ReasonTooLarge auth.Reason = "alert_too_large"
)

// Labels in responses.
const (
	LabelTruePositive  = "true_positive"
	LabelFalsePositive = "false_positive"
)

// Limits bounds the work the handler does.
type Limits struct {
	// MaxBody is the largest request body, in bytes.
	MaxBody int64
	// MaxTokens is the most matches one request may report. A request
	// with more is rejected with 413 before any token is looked up.
	MaxTokens int
	// KeyTTL is how long fetched keys are trusted before the handler
	// fetches them again.
	KeyTTL time.Duration
	// KeyRefetch is the shortest time between two fetches of the keys. A
	// request that names an unknown key fetches them again only after it.
	KeyRefetch time.Duration
	// ReplayWindow is how long the handler remembers request signatures,
	// to reject replays, and reported tokens, to skip them.
	ReplayWindow time.Duration
	// MaxRemembered caps the signatures and the tokens remembered. Beyond
	// it, the oldest are forgotten first.
	MaxRemembered int
}

// DefaultLimits returns the defaults: a 1 MiB body, 1,000 tokens per
// request, keys trusted for 1 hour and fetched at most once a minute, and
// a 24-hour replay window of up to 100,000 signatures and tokens.
func DefaultLimits() Limits {
	return Limits{
		MaxBody: 1 << 20, MaxTokens: 1000, KeyTTL: time.Hour, KeyRefetch: time.Minute,
		ReplayWindow: 24 * time.Hour, MaxRemembered: 100_000,
	}
}

func (l Limits) validate() error {
	if l.MaxBody <= 0 || l.MaxTokens <= 0 || l.KeyTTL <= 0 || l.KeyRefetch <= 0 ||
		l.ReplayWindow <= 0 || l.MaxRemembered <= 0 {
		return fmt.Errorf("%w: every leakscan limit must be positive", auth.ErrInvalidInput)
	}
	return nil
}

// Option configures a [Handler].
type Option func(*config)

type config struct {
	keys     KeySource
	client   *http.Client
	limits   Limits
	revokers []Revoker
}

// Revoker revokes a leaked credential that isn't one of the service's own
// tokens, such as an API key that the application stores. It reports
// whether the token is one it knows, revoked now or before, and returns
// an error only when it couldn't tell, so the provider retries. source is
// where the token was found.
type Revoker func(ctx context.Context, token, source string) (ours bool, err error)

// WithRevoker adds r. The handler asks each revoker in order, after
// [auth.Service.RevokeLeaked], until one knows the token; the label is
// true_positive when one does.
func WithRevoker(r Revoker) Option {
	return func(c *config) {
		if r != nil {
			c.revokers = append(c.revokers, r)
		}
	}
}

// WithKeySource replaces the source of signing keys. Tests use it; in
// production, the default fetches GitHub's keys from [KeysURL].
func WithKeySource(src KeySource) Option { return func(c *config) { c.keys = src } }

// WithHTTPClient sets the client that fetches GitHub's keys, for example
// to use a proxy. The URL stays [KeysURL]. It has no effect with
// [WithKeySource].
func WithHTTPClient(client *http.Client) Option { return func(c *config) { c.client = client } }

// WithLimits replaces [DefaultLimits].
func WithLimits(l Limits) Option { return func(c *config) { c.limits = l } }

// Handler is an http.Handler for secret-scanning alerts. It is safe for
// concurrent use.
type Handler struct {
	svc    *auth.Service
	rt     auth.Runtime
	log    *slog.Logger
	limits Limits
	keys   *keyCache
	// revokers handle tokens that aren't the service's own.
	revokers []Revoker
	// seen holds the digests of verified signatures, to reject replays.
	seen *window[[32]byte, struct{}]
	// reported holds the labels of tokens already handled, by hash.
	reported *window[[32]byte, string]
}

// New returns a Handler that revokes leaked tokens of svc.
func New(svc *auth.Service, opts ...Option) (*Handler, error) {
	if svc == nil {
		return nil, fmt.Errorf("%w: nil service", auth.ErrInvalidInput)
	}
	c := config{limits: DefaultLimits()}
	for _, opt := range opts {
		opt(&c)
	}
	if err := c.limits.validate(); err != nil {
		return nil, err
	}
	if c.keys == nil {
		c.keys = GitHubKeys(c.client)
	}
	rt := svc.Runtime()
	return &Handler{
		svc: svc, rt: rt, log: rt.Logger(), limits: c.limits, revokers: c.revokers,
		keys:     &keyCache{src: c.keys, ttl: c.limits.KeyTTL, refetch: c.limits.KeyRefetch, now: rt.Now},
		seen:     newWindow[[32]byte, struct{}](c.limits.ReplayWindow, c.limits.MaxRemembered),
		reported: newWindow[[32]byte, string](c.limits.ReplayWindow, c.limits.MaxRemembered),
	}, nil
}

// alert is one match in a request.
type alert struct {
	Token  string `json:"token"`
	Type   string `json:"type"`
	URL    string `json:"url"`
	Source string `json:"source"`
}

// result is one entry of the response.
type result struct {
	TokenHash string `json:"token_hash"`
	TokenType string `json:"token_type"`
	Label     string `json:"label"`
}

// rejection is why a request was refused: the status for the client and
// the reason for the audit log.
type rejection struct {
	status int
	reason auth.Reason
	err    error
}

func (r *rejection) Error() string { return fmt.Sprintf("leakscan: %s: %v", r.reason, r.err) }

func reject(status int, reason auth.Reason, err error) *rejection {
	return &rejection{status: status, reason: reason, err: err}
}

// ServeHTTP implements http.Handler.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writeStatus(w, http.StatusMethodNotAllowed)
		return
	}
	if err := h.rt.Allow(ctx, Action, ""); err != nil {
		if wait := auth.RetryAfter(err); wait > 0 {
			w.Header().Set("Retry-After", strconv.Itoa(int((wait+time.Second-1)/time.Second)))
			writeStatus(w, http.StatusTooManyRequests)
			return
		}
		h.serverError(ctx, w, err)
		return
	}
	body, sig, err := h.verify(ctx, w, r)
	if err != nil {
		var rej *rejection
		if !errors.As(err, &rej) {
			h.serverError(ctx, w, err)
			return
		}
		h.log.LogAttrs(ctx, slog.LevelWarn, "leakscan: rejected alert", slog.String("error", err.Error()))
		h.rt.Report(ctx, Action, "", auth.RejectFactor(rej.reason))
		writeStatus(w, rej.status)
		return
	}
	h.rt.Report(ctx, Action, "", nil)
	results, err := h.handle(ctx, body)
	if err != nil {
		var rej *rejection
		if errors.As(err, &rej) {
			// The provider signed a request this handler can't take. It's
			// not an attack, so it isn't recorded as a failed attempt.
			h.log.LogAttrs(ctx, slog.LevelError, "leakscan: signed alert refused", slog.String("error", err.Error()))
			writeStatus(w, rej.status)
			return
		}
		// Let the provider retry: revocation is idempotent.
		h.seen.remove(sig)
		h.serverError(ctx, w, err)
		return
	}
	out, err := json.Marshal(results)
	if err != nil {
		h.serverError(ctx, w, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	if _, err := w.Write(out); err != nil {
		h.log.LogAttrs(ctx, slog.LevelWarn, "leakscan: writing response", slog.String("error", err.Error()))
	}
}

// Header limits. A DER-encoded P-256 signature is at most 72 bytes, 96 in
// base64.
const maxSignatureLen = 128

// verify reads the body and checks its signature. It returns the body and
// the digest of the signature, or a *rejection, or another error when the
// keys couldn't be fetched.
func (h *Handler) verify(ctx context.Context, w http.ResponseWriter, r *http.Request) (body []byte, seenKey [32]byte, err error) {
	body, err = io.ReadAll(http.MaxBytesReader(w, r.Body, h.limits.MaxBody))
	if err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			return nil, [32]byte{}, reject(http.StatusRequestEntityTooLarge, ReasonTooLarge, err)
		}
		return nil, [32]byte{}, reject(http.StatusBadRequest, ReasonSignatureInvalid, err)
	}
	id, encoded := r.Header.Get(HeaderKeyID), r.Header.Get(HeaderSignature)
	if id == "" || len(id) > maxKeyIDLen || encoded == "" || len(encoded) > maxSignatureLen {
		return nil, [32]byte{}, reject(http.StatusBadRequest, ReasonSignatureInvalid, errors.New("missing or oversized signature headers"))
	}
	sig, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return nil, [32]byte{}, reject(http.StatusBadRequest, ReasonSignatureInvalid, err)
	}
	key, err := h.keys.key(ctx, id)
	switch {
	case errors.Is(err, errUnknownKey):
		return nil, [32]byte{}, reject(http.StatusBadRequest, ReasonSignatureInvalid, err)
	case err != nil:
		return nil, [32]byte{}, err
	}
	digest := sha256.Sum256(body)
	if !ecdsa.VerifyASN1(key, digest[:], sig) {
		return nil, [32]byte{}, reject(http.StatusBadRequest, ReasonSignatureInvalid, errors.New("signature doesn't verify"))
	}
	// ECDSA signatures are malleable: (r, s) and (r, -s mod n) both verify,
	// and DER allows more than one encoding of each. Remembering the
	// signature would let a replay through with a changed one, so the
	// handler remembers the signed body, with the key that signed it.
	seenKey = sha256.Sum256(append([]byte(id+"\x00"), digest[:]...))
	if !h.seen.add(seenKey, struct{}{}, h.rt.Now()) {
		return nil, [32]byte{}, reject(http.StatusBadRequest, ReasonReplayed, errors.New("request already seen"))
	}
	return body, seenKey, nil
}

// handle revokes the tokens in a verified body and returns the labels.
func (h *Handler) handle(ctx context.Context, body []byte) ([]result, error) {
	alerts, err := parseAlerts(body, h.limits.MaxTokens)
	switch {
	case errors.Is(err, errTooManyTokens):
		return nil, reject(http.StatusRequestEntityTooLarge, ReasonTooLarge, err)
	case err != nil:
		return nil, reject(http.StatusBadRequest, "", err)
	}
	results := make([]result, 0, len(alerts))
	done := make(map[[32]byte]bool, len(alerts))
	for i := range alerts {
		a := &alerts[i]
		hash := sha256.Sum256([]byte(a.Token))
		if done[hash] {
			continue
		}
		done[hash] = true
		label, err := h.label(ctx, a, hash)
		if err != nil {
			return nil, err
		}
		results = append(results, result{TokenHash: hex.EncodeToString(hash[:]), TokenType: cleanType(a.Type), Label: label})
	}
	return results, nil
}

// label revokes one reported token, unless it was reported within the
// replay window, and returns its label.
func (h *Handler) label(ctx context.Context, a *alert, hash [32]byte) (string, error) {
	now := h.rt.Now()
	if label, ok := h.reported.get(hash, now); ok {
		return label, nil
	}
	ours, err := h.svc.RevokeLeaked(ctx, a.Token, sourceOf(a))
	if err != nil {
		return "", err
	}
	for _, r := range h.revokers {
		if ours {
			break
		}
		if ours, err = r(ctx, a.Token, sourceOf(a)); err != nil {
			return "", err
		}
	}
	label := LabelFalsePositive
	if ours {
		label = LabelTruePositive
	}
	h.reported.add(hash, label, now)
	return label, nil
}

// sourceOf returns where a token was found: the URL when the provider gave
// one, or else the kind of place, such as "github:npm".
func sourceOf(a *alert) string {
	if a.URL != "" {
		return a.URL
	}
	if a.Source != "" {
		return "github:" + a.Source
	}
	return "github"
}

// maxTypeLen caps the token type echoed back in a response.
const maxTypeLen = 128

// cleanType returns the provider's token type, cut to maxTypeLen bytes of
// printable UTF-8, to echo back in the response.
func cleanType(s string) string {
	var b strings.Builder
	for _, r := range strings.ToValidUTF8(s, "") {
		if !unicode.IsPrint(r) {
			continue
		}
		if b.Len()+utf8.RuneLen(r) > maxTypeLen {
			break
		}
		b.WriteRune(r)
	}
	return b.String()
}

// errTooManyTokens means a request reported more than Limits.MaxTokens.
var errTooManyTokens = errors.New("leakscan: too many tokens in one request")

// parseAlerts decodes a request body: a JSON array of matches, with
// nothing after it. It stops as soon as the array exceeds maxTokens.
func parseAlerts(body []byte, maxTokens int) ([]alert, error) {
	dec := json.NewDecoder(bytes.NewReader(body))
	tok, err := dec.Token()
	if err != nil {
		return nil, fmt.Errorf("leakscan: decoding alerts: %w", err)
	}
	if d, ok := tok.(json.Delim); !ok || d != '[' {
		return nil, errors.New("leakscan: alerts must be a JSON array")
	}
	var out []alert
	for dec.More() {
		if len(out) == maxTokens {
			return nil, errTooManyTokens
		}
		var a alert
		if err := dec.Decode(&a); err != nil {
			return nil, fmt.Errorf("leakscan: decoding alert %d: %w", len(out), err)
		}
		out = append(out, a)
	}
	if _, err := dec.Token(); err != nil {
		return nil, fmt.Errorf("leakscan: decoding alerts: %w", err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("leakscan: data after the alerts array")
	}
	return out, nil
}

func (h *Handler) serverError(ctx context.Context, w http.ResponseWriter, err error) {
	h.log.LogAttrs(ctx, slog.LevelError, "leakscan: server error", slog.String("error", err.Error()))
	writeStatus(w, http.StatusServiceUnavailable)
}

// writeStatus writes a plain-text response with the status text only, so
// responses never say more than the status code.
func writeStatus(w http.ResponseWriter, status int) {
	http.Error(w, http.StatusText(status), status)
}
