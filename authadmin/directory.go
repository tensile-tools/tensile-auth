package authadmin

import (
	"context"
	"log/slog"

	auth "tensile.tools/auth"
)

// Profile is what the application's user directory says about a user. The
// library owns no accounts, so it shows profiles only when the
// application passes a [Directory].
type Profile struct {
	// Name is the name to show, for example a display name or an email
	// address.
	Name string
	// Email is the user's email address, if the application has one.
	Email string
	// Admin reports whether the application treats the user as an
	// administrator.
	Admin bool
	// Disabled reports whether the application has disabled the account.
	Disabled bool
}

// Directory returns the profiles of users, keyed by user ID. It may leave
// out users it doesn't know. The admin API calls it with at most one page
// of users at a time.
type Directory func(ctx context.Context, users []auth.UserID) (map[auth.UserID]Profile, error)

// WithDirectory adds the application's profiles to users in responses:
// the user list, a user's summary, and the caller's own session. When the
// directory fails, responses leave profiles out and the error is logged,
// so an outage of the directory never hides sessions or agents.
func WithDirectory(d Directory) Option { return func(c *config) { c.directory = d } }

// profiles looks up users in the directory, if there is one. A failed
// lookup returns no profiles.
func (h *handler) profiles(ctx context.Context, users ...auth.UserID) map[auth.UserID]Profile {
	if h.directory == nil || len(users) == 0 {
		return nil
	}
	out, err := h.directory(ctx, users)
	if err != nil {
		h.log.LogAttrs(ctx, slog.LevelError, "authadmin: user directory failed", slog.String("error", err.Error()))
		return nil
	}
	return out
}

type profileJSON struct {
	Name     string `json:"name,omitempty"`
	Email    string `json:"email,omitempty"`
	Admin    bool   `json:"admin"`
	Disabled bool   `json:"disabled"`
}

func toProfile(p Profile, ok bool) *profileJSON {
	if !ok {
		return nil
	}
	return &profileJSON{Name: cleanProfile(p.Name), Email: cleanProfile(p.Email), Admin: p.Admin, Disabled: p.Disabled}
}

// maxProfileLen caps profile strings, so a directory can't bloat responses.
const maxProfileLen = 256

func cleanProfile(s string) string {
	if len(s) > maxProfileLen {
		return s[:maxProfileLen]
	}
	return s
}
