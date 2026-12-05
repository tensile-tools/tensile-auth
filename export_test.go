package auth

import (
	"io"
	"time"

	"tensile.tools/auth/internal/token"
)

// SetRandForTest replaces the randomness source. Tests only.
func SetRandForTest(s *Service, r io.Reader) { s.rand = r }

// FailureKeys returns how many failure keys s tracks.
func FailureKeys(s *Service) int {
	s.failures.mu.Lock()
	defer s.failures.mu.Unlock()
	return len(s.failures.anonymous.keys) + len(s.failures.attributed.keys)
}

// ClaimCodeForTest returns a new, well-formed claim code of s's brand.
func ClaimCodeForTest(s *Service) string {
	code, err := token.Generate(s.rand, s.brand, token.KindClaimCode)
	if err != nil {
		panic(err)
	}
	return code
}

// SetApprovalWaitLimitsForTest replaces the limits on open approval
// waits. Tests only.
func SetApprovalWaitLimitsForTest(s *Service, perAgent, total int) {
	s.waits.mu.Lock()
	defer s.waits.mu.Unlock()
	s.waits.maxPerAgent, s.waits.maxTotal = perAgent, total
}

// ApprovalWaitsForTest returns how many approval waits s holds open, and
// how many approvals have a subscribed signal. Tests only.
func ApprovalWaitsForTest(s *Service) (open, signals int) {
	s.waits.mu.Lock()
	defer s.waits.mu.Unlock()
	return s.waits.total, len(s.waits.signals)
}

// SetApprovalPollForTest sets how often s's approval waits reread the
// store. Tests only.
func SetApprovalPollForTest(s *Service, d time.Duration) {
	s.waits.mu.Lock()
	defer s.waits.mu.Unlock()
	s.waits.poll = d
}
