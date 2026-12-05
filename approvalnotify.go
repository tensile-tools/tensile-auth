package auth

import (
	"context"
	"fmt"
	"log/slog"
	"time"
)

// ApprovalNotifier tells a person that their agent asked for an approval,
// for example by email or in a chat channel. a is the new approval and
// url its page from [WithApprovalURL], or empty without it. Send the
// person the summary and the link; never send anything that grants the
// approval by itself.
type ApprovalNotifier func(ctx context.Context, a Approval, url string) error

// Limits of an [ApprovalNotifier].
const (
	// MaxApprovalNotifications is how many notifications run at once. A
	// new approval while that many run is logged and not notified.
	MaxApprovalNotifications = 32
	// ApprovalNotifyTimeout is how long one notification may run before
	// its context ends.
	ApprovalNotifyTimeout = 30 * time.Second
)

// WithApprovalNotifier calls n once for each new approval, after it is
// stored and recorded: never for a request that [Service.RequestApproval]
// answered with an approval that was already pending, and never for a
// refused request. n runs in its own goroutine under a context that the
// request's end doesn't cancel and that ends after
// [ApprovalNotifyTimeout], so it never delays or fails the agent's
// request. An error or a panic from n is logged to [WithLogger]'s logger.
func WithApprovalNotifier(n ApprovalNotifier) Option { return func(s *Service) { s.notify = n } }

// notifyApproval starts the notifier for a, if there is one and it has a
// free slot.
func (s *Service) notifyApproval(ctx context.Context, a Approval) {
	if s.notify == nil {
		return
	}
	select {
	case s.notifying <- struct{}{}:
	default:
		s.log.LogAttrs(ctx, slog.LevelWarn, "auth: approval notifier busy; not notified",
			slog.String("approval", a.ID), slog.Int("running", MaxApprovalNotifications))
		return
	}
	ctx = context.WithoutCancel(ctx)
	go func() {
		defer func() { <-s.notifying }()
		defer func() {
			if r := recover(); r != nil {
				s.log.LogAttrs(ctx, slog.LevelError, "auth: approval notifier panicked",
					slog.String("approval", a.ID), slog.String("panic", fmt.Sprint(r)))
			}
		}()
		nctx, cancel := context.WithTimeout(ctx, ApprovalNotifyTimeout)
		defer cancel()
		if err := s.notify(nctx, a, a.URL); err != nil {
			s.log.LogAttrs(ctx, slog.LevelError, "auth: approval notifier failed",
				slog.String("approval", a.ID), slog.Any("error", err))
		}
	}()
}
