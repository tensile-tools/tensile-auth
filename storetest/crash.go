package storetest

import (
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"

	auth "tensile.tools/auth"
)

// Environment variables that carry the crash test's state from the parent
// test process to the child process it starts.
const (
	envCrashChild = "STORETEST_CRASH_CHILD"
	envCrashState = "STORETEST_CRASH_STATE"
	envCrashID    = "STORETEST_CRASH_SESSION"
	envCrashOld   = "STORETEST_CRASH_OLD"
	envCrashNext  = "STORETEST_CRASH_NEXT"
)

const crashMarker = "storetest: reached the middle of SwapToken"

// CrashFunc opens a store for the database identified by state. The crash
// test calls it in the parent process and in a child process, so it must
// reach the same database from both.
type CrashFunc func(t *testing.T, state string) auth.Store

// CrashDuringRotation checks that a process killed in the middle of
// SwapToken leaves the rotation undone: the old token is still current,
// the new token is unknown, and no rotation event was recorded. A
// half-done rotation could log the user out or leave a token that can't be
// found.
//
// The test starts a child copy of the test binary that calls SwapToken
// with setHook installed. The hook must run inside SwapToken's transaction,
// between its writes; the child kills itself there with SIGKILL, so no
// deferred rollback runs. The parent then reopens the database and checks
// its state.
//
// Call it from a top-level test function, and pass the same state each
// time: for example, a database path or schema name.
func CrashDuringRotation(t *testing.T, state string, open CrashFunc, setHook func(func())) {
	t.Helper()
	if os.Getenv(envCrashChild) == t.Name() {
		crashChild(t, open, setHook)
		return
	}

	st := open(t, state)
	r := newRecord("u1", nil)
	mustInsert(t, st, &r)
	before := len(allEvents(t, st))
	next := newHash()

	cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^"+t.Name()+"$", "-test.count=1") //nolint:gosec // G204: re-runs this test binary
	cmd.Env = append(os.Environ(),
		envCrashChild+"="+t.Name(),
		envCrashState+"="+state,
		envCrashID+"="+string(r.ID),
		envCrashOld+"="+hex.EncodeToString(r.CurrentHash[:]),
		envCrashNext+"="+hex.EncodeToString(next[:]),
	)
	out, err := cmd.CombinedOutput()
	if !strings.Contains(string(out), crashMarker) {
		t.Fatalf("child never reached the middle of SwapToken (err %v):\n%s", err, out)
	}
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) {
		t.Fatalf("child was not killed (err %v):\n%s", err, out)
	}

	st = open(t, state)
	got, m := mustFind(t, st, r.CurrentHash)
	if m != auth.MatchCurrent || got.PreviousHash != ([32]byte{}) {
		t.Fatalf("after the crash the old token is %v with previous hash %x; want current, none", m, got.PreviousHash)
	}
	if _, _, err := st.SessionByHash(t.Context(), next); !errors.Is(err, auth.ErrNotFound) {
		t.Fatalf("after the crash the new token lookup returned %v; want ErrNotFound", err)
	}
	if after := len(allEvents(t, st)); after != before {
		t.Fatalf("the crashed rotation recorded %d events", after-before)
	}
	// The session is still usable: a fresh rotation succeeds.
	if err := st.SwapToken(t.Context(), r.ID, auth.Swap{Old: r.CurrentHash, Next: next, GraceUntil: base}, event(auth.EventSessionRotated, base)); err != nil {
		t.Fatalf("rotating after the crash: %v", err)
	}
}

func crashChild(t *testing.T, open CrashFunc, setHook func(func())) {
	t.Helper()
	old, err1 := hex.DecodeString(os.Getenv(envCrashOld))
	next, err2 := hex.DecodeString(os.Getenv(envCrashNext))
	if err := errors.Join(err1, err2); err != nil || len(old) != 32 || len(next) != 32 {
		t.Fatalf("bad crash state from parent: %v", err)
	}
	st := open(t, os.Getenv(envCrashState))
	setHook(func() {
		fmt.Println(crashMarker)
		p, err := os.FindProcess(os.Getpid())
		if err == nil {
			err = p.Kill()
		}
		if err != nil {
			t.Fatalf("killing the child process: %v", err)
		}
		select {} // wait for the kill
	})
	err := st.SwapToken(t.Context(), auth.SessionID(os.Getenv(envCrashID)),
		auth.Swap{Old: [32]byte(old), Next: [32]byte(next), GraceUntil: base}, event(auth.EventSessionRotated, base))
	t.Fatalf("SwapToken returned (%v) instead of reaching the hook", err)
}
