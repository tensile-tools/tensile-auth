package auth_test

import (
	"errors"
	"testing"
	"time"

	auth "tensile.tools/auth"
	"tensile.tools/auth/cachestore"
	"tensile.tools/auth/memstore"
)

// modelSession is the reference model's view of one session.
type modelSession struct {
	tok     auth.Token
	p       auth.Principal
	parent  int // index into sessions, -1 for a human session
	revoked bool
}

// FuzzSessionOps drives random sequences of start, delegate, rotate, revoke
// and clock advances, and after every step checks that the service agrees
// with a simple reference model about which tokens work.
func FuzzSessionOps(f *testing.F) {
	f.Add([]byte{0, 1, 1, 2, 3, 4, 1, 0, 3, 2})
	f.Add([]byte{0, 0, 1, 1, 1, 1, 1, 3, 0, 4, 4, 4})
	f.Add([]byte{1, 0, 1, 1, 2, 3, 4, 1, 0, 3, 2, 4})
	f.Fuzz(func(t *testing.T, ops []byte) {
		if len(ops) > 64 {
			ops = ops[:64]
		}
		pol := auth.DefaultPolicy()
		// Idle equal to max makes expiry the only time limit, which keeps
		// the model simple without weakening what it checks.
		pol.HumanIdle, pol.HumanMax = 6*time.Hour, 6*time.Hour
		pol.AgentIdle, pol.AgentMax = 2*time.Hour, 2*time.Hour
		pol.MaxDepth = 3
		c := &clock{now: t0}
		// Odd first bytes run the same model through the cache, with a TTL
		// long enough that stale entries would show up as wrong answers.
		var store auth.Store = memstore.New()
		if len(ops) > 0 && ops[0]%2 == 1 {
			store = cachestore.New(memstore.New(), cachestore.WithClock(c.Now), cachestore.WithTTL(time.Minute))
		}
		svc, err := auth.New(store, auth.WithPolicy(pol), auth.WithClock(c.Now))
		if err != nil {
			t.Fatal(err)
		}
		m := &model{t: t, svc: svc, clock: c, pol: pol}
		for i, op := range ops {
			m.step(op, i)
			m.check()
		}
	})
}

type model struct {
	t        *testing.T
	svc      *auth.Service
	clock    *clock
	pol      auth.Policy
	sessions []modelSession
	agents   map[auth.UserID]auth.AgentID
}

func (m *model) live(i int) bool {
	s := m.sessions[i]
	for j := i; j >= 0; j = m.sessions[j].parent {
		if m.sessions[j].revoked {
			return false
		}
	}
	return m.clock.Now().Before(s.p.ExpiresAt)
}

func (m *model) step(op byte, i int) {
	ctx := m.t.Context()
	n := len(m.sessions)
	pick := 0
	if n > 0 {
		pick = int(op>>3) % n
	}
	switch op % 5 {
	case 0: // start a human session
		tok, p, err := m.svc.StartSession(ctx, "alice", auth.StartOptions{Scopes: []string{"a", "b"}})
		if err != nil {
			m.t.Fatalf("StartSession: %v", err)
		}
		m.sessions = append(m.sessions, modelSession{tok: tok, p: p, parent: -1})
	case 1: // delegate from a random session
		if n == 0 {
			return
		}
		m.delegate(pick)
	case 2: // rotate a random human session
		if n == 0 || m.sessions[pick].parent != -1 || !m.live(pick) {
			return
		}
		var (
			tok auth.Token
			err error
		)
		if op&0x80 != 0 { // half of rotations are step-ups
			proof := auth.Proof{User: "alice", Method: auth.MethodPasskey, At: m.clock.Now(), UserVerified: true}
			tok, _, err = m.svc.StepUp(ctx, m.sessions[pick].tok.Reveal(), proof)
		} else {
			tok, err = m.svc.Rotate(ctx, m.sessions[pick].tok.Reveal())
		}
		if err != nil {
			m.t.Fatalf("rotate or step up live human session %d: %v", pick, err)
		}
		m.sessions[pick].tok = tok
	case 3: // revoke a random session
		if n == 0 {
			return
		}
		if err := m.svc.Revoke(ctx, m.sessions[pick].p.Session); err != nil {
			m.t.Fatalf("Revoke: %v", err)
		}
		m.sessions[pick].revoked = true
	case 4: // advance the clock
		m.clock.Advance(time.Duration(int(op)%7+1) * 20 * time.Minute)
	}
	_ = i
}

func (m *model) delegate(parent int) {
	ctx := m.t.Context()
	pp := m.sessions[parent].p
	if m.agents == nil {
		m.agents = map[auth.UserID]auth.AgentID{}
	}
	spec := auth.DelegateSpec{Scopes: []string{"a"}}
	if !pp.IsAgent() {
		if _, ok := m.agents[pp.User]; !ok {
			a, err := m.svc.CreateAgent(ctx, pp, auth.AgentSpec{Name: "bot", Scopes: []string{"a"}})
			if err != nil {
				m.t.Fatalf("CreateAgent: %v", err)
			}
			m.agents[pp.User] = a.ID
		}
		spec.Agent = m.agents[pp.User]
	}
	tok, p, err := m.svc.Delegate(ctx, pp, spec)
	wantOK := m.live(parent) && pp.Depth < m.pol.MaxDepth
	switch {
	case wantOK && err != nil:
		m.t.Fatalf("Delegate from live session %d failed: %v", parent, err)
	case !wantOK && err == nil:
		m.t.Fatalf("Delegate from dead or too-deep session %d succeeded", parent)
	case !wantOK:
		return
	}
	if p.User != pp.User || p.Depth != pp.Depth+1 || p.ExpiresAt.After(pp.ExpiresAt) {
		m.t.Fatalf("delegated session breaks attenuation: parent %+v child %+v", pp, p)
	}
	m.sessions = append(m.sessions, modelSession{tok: tok, p: p, parent: parent})
}

func (m *model) check() {
	for i := range m.sessions {
		_, err := m.svc.Authenticate(m.t.Context(), m.sessions[i].tok.Reveal())
		live := m.live(i)
		switch {
		case live && err != nil:
			m.t.Fatalf("session %d should work but failed: %v (%s)", i, err, auth.ReasonOf(err))
		case !live && err == nil:
			m.t.Fatalf("session %d should be dead but authenticated", i)
		case err != nil && !errors.Is(err, auth.ErrUnauthenticated):
			m.t.Fatalf("session %d: unexpected error %v", i, err)
		}
	}
}
