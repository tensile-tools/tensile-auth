package password_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"fmt"
	"log/slog"
	"sync"
	"testing"
	"time"

	auth "tensile.tools/auth"
	"tensile.tools/auth/memstore"
	"tensile.tools/auth/password"
)

var t0 = time.Date(2026, 11, 27, 9, 0, 0, 0, time.UTC)

const (
	goodPassword  = "correct horse battery staple"
	otherPassword = "purple monkey dishwasher lamp"
)

type clock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *clock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

// recStore counts the calls that equal-work tests compare.
type recStore struct {
	*memstore.Store
	mu    sync.Mutex
	calls map[string]int
}

func (s *recStore) count(name string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls[name]++
}

// take returns the counts so far and resets them.
func (s *recStore) take() map[string]int {
	s.mu.Lock()
	defer s.mu.Unlock()
	c := s.calls
	s.calls = map[string]int{}
	return c
}

func (s *recStore) PasswordByEmail(ctx context.Context, key string) (auth.EmailRecord, auth.PasswordRecord, error) {
	s.count("PasswordByEmail")
	return s.Store.PasswordByEmail(ctx, key)
}

func (s *recStore) PutCeremony(ctx context.Context, c auth.Ceremony) error {
	s.count("PutCeremony")
	return s.Store.PutCeremony(ctx, c)
}

func (s *recStore) ConsumeCeremony(ctx context.Context, id [32]byte, now time.Time, kinds ...string) (auth.Ceremony, error) {
	s.count("ConsumeCeremony")
	return s.Store.ConsumeCeremony(ctx, id, now, kinds...)
}

func (s *recStore) ClaimEmail(ctx context.Context, c auth.EmailClaim) error {
	s.count("ClaimEmail")
	return s.Store.ClaimEmail(ctx, c)
}

func (s *recStore) Password(ctx context.Context, u auth.UserID) (auth.PasswordRecord, error) {
	s.count("Password")
	return s.Store.Password(ctx, u)
}

func (s *recStore) CeremonyByID(ctx context.Context, id [32]byte, now time.Time) (auth.Ceremony, error) {
	s.count("CeremonyByID")
	return s.Store.CeremonyByID(ctx, id, now)
}

// mailbox records messages.
type mailbox struct {
	mu   sync.Mutex
	msgs []password.Message
	err  error
}

func (m *mailbox) Send(_ context.Context, msg password.Message) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.msgs = append(m.msgs, msg)
	return m.err
}

// take returns the messages so far and clears them.
func (m *mailbox) take() []password.Message {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := m.msgs
	m.msgs = nil
	return out
}

// last returns the last message of kind, or fails.
func (m *mailbox) last(t *testing.T, kind password.MessageKind) password.Message {
	t.Helper()
	m.mu.Lock()
	defer m.mu.Unlock()
	for i := len(m.msgs) - 1; i >= 0; i-- {
		if m.msgs[i].Kind == kind {
			return m.msgs[i]
		}
	}
	t.Fatalf("no %s message among %d", kind, len(m.msgs))
	return password.Message{}
}

// limiter allows everything unless an action is blocked, and records
// every attempt.
type limiter struct {
	mu       sync.Mutex
	blocked  map[string]bool
	attempts []auth.Attempt
}

func (l *limiter) Allow(_ context.Context, a auth.Attempt) (time.Duration, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.attempts = append(l.attempts, a)
	if l.blocked[a.Action] || l.blocked["*"] {
		return time.Minute, nil
	}
	return 0, nil
}

func (*limiter) Report(context.Context, auth.Attempt, bool) {}

func (l *limiter) block(action string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.blocked == nil {
		l.blocked = map[string]bool{}
	}
	l.blocked[action] = true
}

func (l *limiter) take() []auth.Attempt {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := l.attempts
	l.attempts = nil
	return out
}

type fixture struct {
	svc   *auth.Service
	store *recStore
	pw    *password.Passwords
	mail  *mailbox
	lim   *limiter
	clock *clock
	logs  *syncWriter
	// users the NewUser hook created; refuse makes it refuse.
	mu      sync.Mutex
	created []password.NewUser
	refuse  bool
	nextID  int
}

func (f *fixture) newUser(_ context.Context, n password.NewUser) (auth.UserID, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.refuse {
		return "", nil
	}
	f.nextID++
	f.created = append(f.created, n)
	return auth.UserID(fmt.Sprint("user-", f.nextID)), nil
}

func newFixture(t *testing.T, configure ...func(*password.Config)) *fixture {
	t.Helper()
	f := &fixture{
		store: &recStore{Store: memstore.New(), calls: map[string]int{}},
		mail:  &mailbox{}, lim: &limiter{}, clock: &clock{now: t0}, logs: &syncWriter{w: &bytes.Buffer{}},
	}
	logger := slog.New(slog.NewTextHandler(f.logs, nil))
	svc, err := auth.New(f.store, auth.WithAuditKey(testAuditKey()), auth.WithClock(f.clock.Now), auth.WithLimiter(f.lim), auth.WithLogger(logger))
	if err != nil {
		t.Fatal(err)
	}
	f.svc = svc
	cfg := password.Config{Mailer: f.mail, NewUser: f.newUser, ContextWords: []string{"acme"}}
	for _, c := range configure {
		c(&cfg)
	}
	f.pw, err = password.New(svc, f.store, cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	password.UseParams(f.pw, password.LowParams)
	return f
}

type syncWriter struct {
	mu sync.Mutex
	w  *bytes.Buffer
}

func (s *syncWriter) Write(b []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.w.Write(b)
}

// account stores a user with an address and a password hashed with the
// low parameters, verified or not, without the flows.
func (f *fixture) account(t *testing.T, u auth.UserID, address string, verified bool) auth.EmailRecord {
	t.Helper()
	key, err := password.NormalizeEmail(address)
	if err != nil {
		t.Fatal(err)
	}
	r := auth.EmailRecord{Key: key, Address: address, User: u, CreatedAt: f.clock.Now()}
	if verified {
		r.VerifiedAt = f.clock.Now()
	}
	if err := f.store.Store.ClaimEmail(t.Context(), auth.EmailClaim{Record: r, Hash: password.HashWith(password.LowParams, goodPassword), At: f.clock.Now()}); err != nil {
		t.Fatal(err)
	}
	return r
}

// session starts a human session for u with proofs, or none.
func (f *fixture) session(t *testing.T, u auth.UserID, methods ...auth.Method) (auth.Token, auth.Principal) {
	t.Helper()
	var proofs []auth.Proof
	for _, m := range methods {
		proofs = append(proofs, auth.Proof{User: u, Method: m, Factor: string(m), At: f.clock.Now(), UserVerified: m == auth.MethodPasskey})
	}
	tok, p, err := f.svc.StartSession(t.Context(), u, auth.StartOptions{Proofs: proofs})
	if err != nil {
		t.Fatal(err)
	}
	return tok, p
}

func (f *fixture) events(t *testing.T, kinds ...auth.EventKind) []auth.Event {
	t.Helper()
	f.svc.FlushFailures(t.Context())
	evs, err := f.svc.Events(t.Context(), auth.EventFilter{Kinds: kinds, Limit: 1000})
	if err != nil {
		t.Fatal(err)
	}
	return evs
}

func (f *fixture) logged() string {
	f.logs.mu.Lock()
	defer f.logs.mu.Unlock()
	return f.logs.w.String()
}

// testAuditKey returns a random audit key for a test service. auth.New
// refuses a key whose bytes all have the same value, such as
// make([]byte, auth.MinAuditKeySize).
func testAuditKey() []byte {
	key := make([]byte, auth.MinAuditKeySize)
	_, _ = rand.Read(key) // crypto/rand.Read never returns an error.
	return key
}
