package oauth_test

import (
	"context"
	"net/http"
	"net/url"
	"testing"
	"time"

	auth "tensile.tools/auth"
	"tensile.tools/auth/oauth"
)

type denyAll struct{}

func (denyAll) Allow(context.Context, auth.Attempt) (time.Duration, error) { return time.Minute, nil }
func (denyAll) Report(context.Context, auth.Attempt, bool)                 {}

// A throttled client can't get a device code or revoke by adding the
// device grant type, which only polling the token endpoint may skip.
func TestDeviceGrantTypeDoesntSkipTheLimiter(t *testing.T) {
	t.Parallel()
	e := newEnvWith(t, []auth.Option{auth.WithLimiter(denyAll{})})
	form := url.Values{"client_id": {oauth.GitHubCLIClientID}, "scope": {"repo"}}
	form.Set("grant_type", string(oauth.GrantDeviceCode))
	for _, path := range []string{oauth.PathDeviceCode, oauth.PathRevoke} {
		if st, body := e.call(path, form); st != http.StatusTooManyRequests {
			t.Errorf("%s with the device grant type = %d %v, want 429", path, st, body)
		}
	}
}
