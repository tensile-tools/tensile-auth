package authhttp

import (
	"net/http"
	"strings"
	"time"

	auth "tensile.tools/auth"
)

// label pairs a name with the user-agent markers that identify it, in
// the order they're checked: Edge's user agent also says Chrome and
// Safari, so Edge comes first.
type label struct {
	name    string
	markers []string
}

var (
	browsers = []label{
		{"Edge", []string{"Edg/"}},
		{"Opera", []string{"OPR/", "Opera"}},
		{"Firefox", []string{"Firefox/", "FxiOS/"}},
		{"Chrome", []string{"Chrome/", "CriOS/"}},
		{"Safari", []string{"Safari/"}},
		{"curl", []string{"curl/"}},
		{"git", []string{"git/"}},
		{"gh", []string{"GitHub CLI", "gh/"}},
	}
	systems = []label{
		{"iPhone", []string{"iPhone"}},
		{"iPad", []string{"iPad"}},
		{"Android", []string{"Android"}},
		{"ChromeOS", []string{"CrOS"}},
		{"macOS", []string{"Mac OS X", "Macintosh"}},
		{"Windows", []string{"Windows"}},
		{"Linux", []string{"Linux"}},
	}
)

func match(ua string, labels []label) string {
	for _, l := range labels {
		for _, m := range l.markers {
			if strings.Contains(ua, m) {
				return l.name
			}
		}
	}
	return ""
}

// DeviceLabel names the browser and operating system in a user agent for
// people, for example "Chrome on macOS" or "Safari on iPhone". It returns
// "Unknown device" when it recognizes neither.
func DeviceLabel(userAgent string) string {
	browser, system := match(userAgent, browsers), match(userAgent, systems)
	switch {
	case browser != "" && system != "":
		return browser + " on " + system
	case browser != "":
		return browser
	case system != "":
		return system
	}
	return "Unknown device"
}

// deviceOptions fills o's Device and UserAgent from r when they are empty.
func deviceOptions(r *http.Request, o auth.StartOptions) auth.StartOptions {
	if o.UserAgent == "" {
		o.UserAgent = r.UserAgent()
	}
	if o.Device == "" {
		o.Device = DeviceLabel(o.UserAgent)
	}
	return o
}

// WithRotation rotates a browser session's token on the first request
// after every interval d, for example 15 minutes, so a stolen session
// cookie stops working soon after its owner's next request. Only human
// sessions from the session cookie rotate; the old token keeps working
// for the service's RotateGrace, so concurrent requests from other tabs
// don't fail. A rotation that loses a race to another request is
// skipped.
func WithRotation(d time.Duration) Option { return func(c *config) { c.rotate = d } }

// rotate swaps the cookie's token when it is older than c.rotate.
func (c *config) maybeRotate(w http.ResponseWriter, r *http.Request, svc *auth.Service, raw string, p auth.Principal) {
	if c.rotate <= 0 || p.Kind != auth.SessionHuman || p.IssuedAt.IsZero() {
		return
	}
	if svc.Runtime().Now().Sub(p.IssuedAt) < c.rotate {
		return
	}
	if c.device != nil {
		if bound, err := svc.DeviceBound(r.Context(), p.Session); err != nil || bound {
			return // its browser renews it through DBSC, with a short-lived cookie
		}
	}
	tok, err := svc.Rotate(r.Context(), raw)
	if err != nil {
		return
	}
	SetCookie(w, tok, p.ExpiresAt)
}
