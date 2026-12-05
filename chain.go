package auth

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"time"
)

// The audit log is tamper-evident. The service seals committed events
// into a hash chain: each sealed event gets the next position (Pos) and a
// hash over the previous event's hash and its own fields. Editing, deleting,
// or reordering a sealed event breaks every hash after it, which
// [Service.VerifyAudit] reports.
//
// Someone who can write to the database could rebuild the whole chain, so
// the service also signs the chain head with an Ed25519 key in a
// [Checkpoint]. Store checkpoints somewhere the database's administrators
// can't change, for example a git ref, object storage with retention, or
// another system's log, and verify the chain against them.
//
// Events are sealed after they commit, in batches, rather than when they
// are written, so audited writes never wait for each other. The chain's
// order is the order of sealing, which usually follows Seq.

// ChainHead is the last sealed event: its position and hash. The zero
// ChainHead is the empty chain.
type ChainHead struct {
	Pos  int64
	Hash [32]byte
}

// ChainLink seals one event: the event's Seq, and the position and hash
// it gets.
type ChainLink struct {
	Seq  int64
	Pos  int64
	Hash [32]byte
}

// Checkpoint is a signed chain head.
type Checkpoint struct {
	Head      ChainHead
	At        time.Time
	Signature []byte
}

// ErrAuditTampered means a sealed event or a checkpoint doesn't match the
// chain. The error names the first position that fails.
var ErrAuditTampered = errors.New("auth: audit log has been tampered with")

// sealBatch is how many events one SealAudit transaction seals.
const sealBatch = 500

// chainHash returns the hash of ev at pos, after prev. It covers every
// field the store keeps, in a fixed, length-prefixed encoding.
func chainHash(prev [32]byte, pos int64, ev *Event) [32]byte {
	h := sha256.New()
	h.Write([]byte("tensile-auth/audit-chain/v1\x00"))
	h.Write(prev[:])
	var n [8]byte
	putInt := func(v int64) {
		binary.BigEndian.PutUint64(n[:], uint64(v)) //nolint:gosec // G115: a fixed-width encoding, sign included
		h.Write(n[:])
	}
	putString := func(s string) {
		putInt(int64(len(s)))
		h.Write([]byte(s))
	}
	putTime := func(t time.Time) {
		if t.IsZero() {
			putInt(0)
			return
		}
		putInt(t.UnixMicro())
	}
	putInt(pos)
	putInt(ev.Seq)
	putString(string(ev.Kind))
	putTime(ev.At)
	putString(string(ev.User))
	putString(string(ev.Agent))
	putString(string(ev.Session))
	putString(string(ev.Parent))
	putInt(int64(ev.Count))
	putString(ev.Factor)
	putInt(int64(len(ev.Methods)))
	for _, m := range ev.Methods {
		putString(string(m))
	}
	putString(ev.Action)
	putString(string(ev.Reason))
	putString(ev.Client)
	putTime(ev.Until)
	// Fields added after the first version of the chain are appended,
	// tagged, only when they're set, so events without them keep the
	// hashes they had before the fields existed, and chains sealed then
	// still verify. Setting or clearing one still changes the hash.
	if ev.Source != "" {
		putString("source")
		putString(ev.Source)
	}
	if ev.Detail != "" {
		putString("detail")
		putString(ev.Detail)
	}
	if !ev.Actor.IsZero() {
		putString("actor")
		putString(string(ev.Actor.User))
		putString(string(ev.Actor.Agent))
		putString(string(ev.Actor.Session))
	}
	var out [32]byte
	h.Sum(out[:0])
	return out
}

// SealAudit seals every committed event that isn't sealed yet into the
// hash chain, and returns how many it sealed. It is safe to call from
// several servers at once: the store serializes sealers. [Service.Run]
// calls it once a minute.
func (s *Service) SealAudit(ctx context.Context) (int, error) {
	total := 0
	for {
		n, err := s.store.SealEvents(ctx, sealBatch, func(head ChainHead, evs []Event) ([]ChainLink, error) {
			links := make([]ChainLink, len(evs))
			for i := range evs {
				head.Pos++
				head.Hash = chainHash(head.Hash, head.Pos, &evs[i])
				links[i] = ChainLink{Seq: evs[i].Seq, Pos: head.Pos, Hash: head.Hash}
			}
			return links, nil
		})
		total += n
		if err != nil {
			return total, storeErr("seal audit events", err)
		}
		if n < sealBatch {
			return total, nil
		}
	}
}

// VerifyAudit recomputes the hash chain from the start and returns its
// head. Each checkpoint must match the chain at its position, so a chain
// rebuilt by someone without the checkpoint key fails. It returns an error
// matching [ErrAuditTampered] at the first mismatch.
//
// VerifyAudit covers only sealed events. An event is sealed when
// [Service.SealAudit] runs, which [Service.Run] does once per window, so
// keep Run running. Until then, a change to the event, or its deletion,
// is undetectable, and VerifyAudit still succeeds. VerifyAudit doesn't
// seal: sealing would add events it can't vouch for to the chain. To see
// what it doesn't cover, call [Service.UnsealedAudit].
func (s *Service) VerifyAudit(ctx context.Context, checkpoints ...ChainHead) (ChainHead, error) {
	want := map[int64][32]byte{}
	for _, c := range checkpoints {
		want[c.Pos] = c.Hash
	}
	var head ChainHead
	for {
		evs, err := s.store.ChainEvents(ctx, head.Pos, sealBatch)
		if err != nil {
			return head, storeErr("read audit chain", err)
		}
		for i := range evs {
			ev := &evs[i]
			if ev.Pos != head.Pos+1 {
				return head, fmt.Errorf("%w: position %d is missing", ErrAuditTampered, head.Pos+1)
			}
			hash := chainHash(head.Hash, ev.Pos, ev)
			if hash != ev.Hash {
				return head, fmt.Errorf("%w: event at position %d (seq %d) changed", ErrAuditTampered, ev.Pos, ev.Seq)
			}
			head = ChainHead{Pos: ev.Pos, Hash: hash}
			if h, ok := want[head.Pos]; ok && h != head.Hash {
				return head, fmt.Errorf("%w: chain differs from the checkpoint at position %d", ErrAuditTampered, head.Pos)
			}
			delete(want, head.Pos)
		}
		if len(evs) < sealBatch {
			break
		}
	}
	for pos := range want {
		return head, fmt.Errorf("%w: the chain ends before checkpoint position %d", ErrAuditTampered, pos)
	}
	return head, nil
}

// Checkpoint seals pending events and signs the chain head with key.
// Store the result where the database's administrators can't change it.
//
// Pass the earlier checkpoints you trust, at least the latest one, read
// from that storage. Checkpoint checks their signatures against key's
// public key and verifies the chain against them before it signs, so a
// chain rebuilt since then is reported as [ErrAuditTampered] instead of
// being signed. With no earlier checkpoints, it trusts the chain as it is:
// do that only for the first checkpoint.
func (s *Service) Checkpoint(ctx context.Context, key ed25519.PrivateKey, trusted ...Checkpoint) (Checkpoint, error) {
	if len(key) != ed25519.PrivateKeySize {
		return Checkpoint{}, fmt.Errorf("%w: not an Ed25519 private key", ErrInvalidInput)
	}
	pub, ok := key.Public().(ed25519.PublicKey)
	if !ok {
		return Checkpoint{}, fmt.Errorf("%w: not an Ed25519 private key", ErrInvalidInput)
	}
	heads := make([]ChainHead, len(trusted))
	for i := range trusted {
		if !trusted[i].Verify(pub) {
			return Checkpoint{}, fmt.Errorf("%w: checkpoint at position %d has a bad signature",
				ErrAuditTampered, trusted[i].Head.Pos)
		}
		heads[i] = trusted[i].Head
	}
	if _, err := s.SealAudit(ctx); err != nil {
		return Checkpoint{}, err
	}
	head, err := s.VerifyAudit(ctx, heads...)
	if err != nil {
		return Checkpoint{}, err
	}
	cp := Checkpoint{Head: head, At: s.now().UTC().Truncate(time.Microsecond)}
	cp.Signature = ed25519.Sign(key, cp.message())
	return cp, nil
}

// Verify reports whether cp was signed by the holder of pub.
func (cp *Checkpoint) Verify(pub ed25519.PublicKey) bool {
	return len(pub) == ed25519.PublicKeySize && ed25519.Verify(pub, cp.message(), cp.Signature)
}

func (cp *Checkpoint) message() []byte {
	msg := make([]byte, 0, 64)
	msg = append(msg, "tensile-auth/audit-checkpoint/v1\x00"...)
	msg = binary.BigEndian.AppendUint64(msg, uint64(cp.Head.Pos)) //nolint:gosec // G115: positions are positive
	msg = binary.BigEndian.AppendUint64(msg, uint64(cp.At.UnixMicro()))
	return append(msg, cp.Head.Hash[:]...)
}

// UnsealedAudit returns how many committed events aren't sealed into the
// hash chain yet, and when the oldest of them was recorded, or the zero
// time when every event is sealed. [Service.VerifyAudit] can't detect a
// change to these events. A count that keeps growing, or an oldest time
// more than a few windows old, means nothing runs [Service.Run] or
// [Service.SealAudit]. Like VerifyAudit, it reads every event.
func (s *Service) UnsealedAudit(ctx context.Context) (int, time.Time, error) {
	var (
		n      int
		oldest time.Time
		after  int64
	)
	for {
		evs, err := s.store.ListEvents(ctx, EventFilter{AfterSeq: after, Limit: unsealedBatch})
		if err != nil {
			return 0, time.Time{}, storeErr("list audit events", err)
		}
		for i := range evs {
			if evs[i].Pos == 0 {
				n++
				if oldest.IsZero() || evs[i].At.Before(oldest) {
					oldest = evs[i].At
				}
			}
		}
		if len(evs) < unsealedBatch {
			return n, oldest, nil
		}
		after = evs[len(evs)-1].Seq
	}
}

// unsealedBatch is how many events one UnsealedAudit read lists, the most
// a store must return.
const unsealedBatch = 1000
