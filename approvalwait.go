package auth

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"
)

// MaxApprovalWait is the longest [Service.RedeemApprovalWait] waits.
const MaxApprovalWait = 60 * time.Second

// Limits on the waits that [Service.RedeemApprovalWait] holds open at
// once. A wait over either limit returns [ErrApprovalPending] at once, as
// a redeem without a wait does.
const (
	// MaxApprovalWaitsPerAgent is the most waits one agent holds.
	MaxApprovalWaitsPerAgent = 4
	// MaxApprovalWaits is the most waits one Service holds.
	MaxApprovalWaits = 1024
)

// approvalPoll is how often a wait rereads the store. A decision in this
// process wakes the wait at once; the poll finds a decision made by
// another process that shares the store, and an approval that expired.
const approvalPoll = 2 * time.Second

// approvalWaits counts the open waits and wakes them when their approval
// is decided. The zero value holds the default limits.
type approvalWaits struct {
	mu       sync.Mutex
	total    int
	perAgent map[AgentID]int
	signals  map[string]*approvalSignal
	// maxTotal, maxPerAgent, and poll replace the limits and the poll
	// interval when they are positive, for tests.
	maxTotal, maxPerAgent int
	poll                  time.Duration
}

// approvalSignal is closed when its approval is decided.
type approvalSignal struct {
	ch chan struct{}
	n  int
}

// acquire takes a slot for one of agent's waits, or reports false when
// agent or the service holds its limit.
func (w *approvalWaits) acquire(agent AgentID) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	maxTotal, maxPerAgent := MaxApprovalWaits, MaxApprovalWaitsPerAgent
	if w.maxTotal > 0 {
		maxTotal = w.maxTotal
	}
	if w.maxPerAgent > 0 {
		maxPerAgent = w.maxPerAgent
	}
	if w.total >= maxTotal || w.perAgent[agent] >= maxPerAgent {
		return false
	}
	if w.perAgent == nil {
		w.perAgent = map[AgentID]int{}
	}
	w.total++
	w.perAgent[agent]++
	return true
}

func (w *approvalWaits) release(agent AgentID) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.total--
	w.perAgent[agent]--
	if w.perAgent[agent] <= 0 {
		delete(w.perAgent, agent)
	}
}

// interval returns how often a wait rereads the store.
func (w *approvalWaits) interval() time.Duration {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.poll > 0 {
		return w.poll
	}
	return approvalPoll
}

// subscribe returns the signal that the decision on approval id closes.
// Subscribe before reading the approval's state, so a decision between
// the read and the wait isn't missed.
func (w *approvalWaits) subscribe(id string) *approvalSignal {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.signals == nil {
		w.signals = map[string]*approvalSignal{}
	}
	sig := w.signals[id]
	if sig == nil {
		sig = &approvalSignal{ch: make(chan struct{})}
		w.signals[id] = sig
	}
	sig.n++
	return sig
}

// unsubscribe drops one subscription to sig, and forgets sig when it was
// the last.
func (w *approvalWaits) unsubscribe(id string, sig *approvalSignal) {
	w.mu.Lock()
	defer w.mu.Unlock()
	sig.n--
	if sig.n <= 0 && w.signals[id] == sig {
		delete(w.signals, id)
	}
}

// signal wakes every wait on approval id.
func (w *approvalWaits) signal(id string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if sig := w.signals[id]; sig != nil {
		close(sig.ch)
		delete(w.signals, id)
	}
}

// RedeemApprovalWait is [Service.RedeemApproval] that waits up to wait,
// at most [MaxApprovalWait], while the approval is pending, so an agent
// can hold one request open until its human decides instead of polling.
// raw is the agent's token, which the request already authenticated.
// It returns as soon as the person approves (and spends the approval, as
// RedeemApproval does), denies, or the approval expires, when ctx ends,
// for example because the client disconnected, or with
// [ErrApprovalPending] when wait runs out.
//
// Before each attempt to redeem, the first and every one after a wake-up,
// it authenticates raw again through the store, so a token, agent, or
// session tree revoked during the wait gets [ErrUnauthenticated] and the
// approval stays unspent. A token bound to a key isn't asked for a second
// proof: the request proved the key when it first authenticated. On
// success it returns the agent's principal from that last check; run the
// operation as that principal.
//
// A decision made through this Service wakes the wait at once; a decision
// made by another process that shares the store, a revocation, and an
// expiry are found within 2 seconds. An agent holds at most
// [MaxApprovalWaitsPerAgent] waits and the Service at most
// [MaxApprovalWaits]; a wait over either limit returns ErrApprovalPending
// without waiting.
func (s *Service) RedeemApprovalWait(ctx context.Context, raw, id string, act Action, need Need, wait time.Duration) (Principal, error) {
	if wait < 0 || wait > MaxApprovalWait {
		return Principal{}, fmt.Errorf("%w: wait must be 0 to %v", ErrInvalidInput, MaxApprovalWait)
	}
	agent, err := s.redeemLive(ctx, raw, id, act, need)
	if wait == 0 || !errors.Is(err, ErrApprovalPending) {
		return agent, err
	}
	if !s.waits.acquire(agent.Agent) {
		return Principal{}, err
	}
	defer s.waits.release(agent.Agent)
	deadline, poll := time.Now().Add(wait), s.waits.interval()
	for time.Now().Before(deadline) {
		sig := s.waits.subscribe(id)
		agent, err = s.redeemLive(ctx, raw, id, act, need)
		if !errors.Is(err, ErrApprovalPending) {
			s.waits.unsubscribe(id, sig)
			return agent, err
		}
		t := time.NewTimer(min(poll, time.Until(deadline)))
		select {
		case <-ctx.Done():
			err = ctx.Err()
		case <-sig.ch:
		case <-t.C:
		}
		t.Stop()
		s.waits.unsubscribe(id, sig)
		if ctx.Err() != nil {
			return Principal{}, err
		}
	}
	return Principal{}, err
}

// redeemLive authenticates raw again, then redeems approval id as the
// principal it gets. It returns the principal with ErrApprovalPending,
// so the caller can count the agent's wait.
func (s *Service) redeemLive(ctx context.Context, raw, id string, act Action, need Need) (Principal, error) {
	rec, _, err := s.lookup(ctx, raw, "approval.redeem", lookupRecheck)
	if err != nil {
		return Principal{}, err
	}
	agent := principalOf(&rec)
	err = s.RedeemApproval(ctx, agent, id, act, need)
	switch {
	case err == nil:
		return agent, nil
	case errors.Is(err, ErrApprovalPending):
		return agent, err
	}
	return Principal{}, err
}
