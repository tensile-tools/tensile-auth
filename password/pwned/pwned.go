// Package pwned checks passwords against the Have I Been Pwned range API,
// for password.Config.Breached. It is its own package, so an application
// chooses to make network calls by importing it.
//
// Breached sends only the first 5 hexadecimal characters of the SHA-1 of
// the password, after NFC, and looks for the other 35 in the response
// (k-anonymity). It asks for padding, so the response size doesn't reveal
// the prefix either. SHA-1 is the lookup key that the service defines,
// not a storage hash. The service needs no key and has no rate limit.
package pwned

import (
	"bufio"
	"context"
	"crypto/sha1" //nolint:gosec // G505: SHA-1 is the range API's lookup key, not a storage hash.
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"golang.org/x/text/unicode/norm"
)

// DefaultURL is the range API's endpoint. The hash prefix is appended.
const DefaultURL = "https://api.pwnedpasswords.com/range/"

// maxBody is the most of a response Breached reads.
const maxBody = 1 << 20

// Options configures [New].
type Options struct {
	// Client makes the requests. The default has a 2-second timeout and
	// follows no redirects.
	Client *http.Client
	// URL is the endpoint, to which the prefix is appended. The default
	// is DefaultURL.
	URL string
	// UserAgent identifies the client. The default is
	// "password-range-check", which names no product.
	UserAgent string
	// MinCount refuses a password seen this many times or more. The
	// default is 1.
	MinCount int
}

// Checker implements password.BreachChecker. It is safe for concurrent
// use.
type Checker struct {
	client    *http.Client
	url       string
	userAgent string
	minCount  int
}

// New returns a Checker.
func New(o Options) (*Checker, error) {
	c := &Checker{client: o.Client, url: o.URL, userAgent: o.UserAgent, minCount: o.MinCount}
	if c.client == nil {
		c.client = &http.Client{
			Timeout:       2 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		}
	}
	if c.url == "" {
		c.url = DefaultURL
	}
	if c.userAgent == "" {
		c.userAgent = "password-range-check"
	}
	if c.minCount == 0 {
		c.minCount = 1
	}
	u, err := url.Parse(c.url)
	if err != nil || u.Scheme == "" || u.Host == "" || c.minCount < 1 {
		return nil, fmt.Errorf("pwned: invalid options: URL %q and MinCount %d", c.url, c.minCount)
	}
	return c, nil
}

// Breached reports whether password appears in the breached set at least
// MinCount times. Any status but 200, a malformed line, or a response over
// 1 MiB is an error.
func (c *Checker) Breached(ctx context.Context, password string) (bool, error) {
	sum := sha1.Sum([]byte(norm.NFC.String(password))) //nolint:gosec // G401: the range API's lookup key.
	digest := strings.ToUpper(hex.EncodeToString(sum[:]))
	prefix, suffix := digest[:5], digest[5:]
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.url+prefix, http.NoBody)
	if err != nil {
		return false, fmt.Errorf("pwned: %w", err)
	}
	req.Header.Set("Add-Padding", "true")
	req.Header.Set("User-Agent", c.userAgent)
	resp, err := c.client.Do(req)
	if err != nil {
		return false, fmt.Errorf("pwned: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return false, fmt.Errorf("pwned: the range API answered %s", resp.Status)
	}
	return c.scan(io.LimitReader(resp.Body, maxBody+1), suffix)
}

var errTooLarge = errors.New("pwned: the response is larger than 1 MiB")

// scan looks for suffix in a response of "SUFFIX:COUNT" lines. Padding
// entries have a count of 0 and never match.
func (c *Checker) scan(r io.Reader, suffix string) (bool, error) {
	counter := &countingReader{r: r}
	sc := bufio.NewScanner(counter)
	found := false
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		hash, count, ok := strings.Cut(line, ":")
		n, err := strconv.Atoi(count)
		if !ok || len(hash) != 35 || err != nil || n < 0 {
			return false, errors.New("pwned: a malformed line in the response")
		}
		if n >= c.minCount && strings.EqualFold(hash, suffix) {
			found = true
		}
	}
	if err := sc.Err(); err != nil {
		return false, fmt.Errorf("pwned: reading the response: %w", err)
	}
	if counter.n > maxBody {
		return false, errTooLarge
	}
	return found, nil
}

type countingReader struct {
	r io.Reader
	n int
}

func (c *countingReader) Read(b []byte) (int, error) {
	n, err := c.r.Read(b)
	c.n += n
	return n, err
}
