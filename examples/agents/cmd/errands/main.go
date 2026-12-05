// Command errands is the CLI for the Errands example. It signs in with
// the OAuth device flow, the way gh auth login does, and stores the token
// in the user's config directory.
//
// Usage:
//
//	errands login
//	errands list -household 1
//	errands add -household 1 -title "Buy milk" -amount 350
//	errands done -task 7
//	errands -token $AGENT pay 7
//
// Every command takes -api, the server's URL, and -token, a bearer token
// such as an agent's token or a personal access token, which overrides
// the stored one.
//
// pay asks to mark a task paid as an agent, with the agent's token. The
// server answers with an approval: pay prints its summary, its link, and
// the link as a QR code, then retries with the approval's ID and
// "Prefer: wait=60", so the server holds the retry until the person taps
// their passkey on the link's page. The task is paid once.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// clientID is the CLI's client ID, which the server registers.
const clientID = "errands-cli"

const usage = `usage: errands [-api URL] [-token TOKEN] <command> [flags]

Commands:
  login                                 sign in with the device flow
  list -household ID                    list a household's tasks
  add -household ID -title T [-amount CENTS] [-due YYYY-MM-DD] [-recur R]
                                        add a task
  done -task ID                         mark a task done
  pay TASK                              as an agent: ask the person, wait
                                        for their approval, and mark the
                                        task paid
`

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	err := run(ctx, os.Args[1:])
	stop()
	if errors.Is(err, flag.ErrHelp) {
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "errands:", err)
		os.Exit(1)
	}
}

// cli is the parsed global flags.
type cli struct {
	api   string
	token string
	http  *http.Client
}

func run(ctx context.Context, args []string) error {
	global := flag.NewFlagSet("errands", flag.ContinueOnError)
	global.Usage = func() { fmt.Fprint(os.Stderr, usage) }
	c := &cli{http: &http.Client{Timeout: 30 * time.Second}}
	global.StringVar(&c.api, "api", "http://localhost:8070", "the Errands server's URL")
	global.StringVar(&c.token, "token", "", "a bearer token; overrides the token that login stored")
	if err := global.Parse(args); err != nil {
		return err
	}
	if global.NArg() == 0 {
		global.Usage()
		return flag.ErrHelp
	}
	cmd, rest := global.Arg(0), global.Args()[1:]
	if cmd == "login" {
		return c.login(ctx)
	}
	if c.token == "" {
		tok, err := os.ReadFile(tokenPath())
		if err != nil {
			return errors.New("not signed in: run errands login, or pass -token")
		}
		c.token = strings.TrimSpace(string(tok))
	}
	switch cmd {
	case "list":
		return c.list(ctx, rest)
	case "add":
		return c.add(ctx, rest)
	case "done":
		return c.done(ctx, rest)
	case "pay":
		return c.pay(ctx, rest, os.Stdout)
	}
	global.Usage()
	return fmt.Errorf("unknown command %q", cmd)
}

// tokenPath is where login stores the token: $ERRANDS_TOKEN_FILE, or
// errands/token in the user's config directory.
func tokenPath() string {
	if p := os.Getenv("ERRANDS_TOKEN_FILE"); p != "" {
		return p
	}
	dir, err := os.UserConfigDir()
	if err != nil {
		dir = os.TempDir()
	}
	return filepath.Join(dir, "errands", "token")
}

// deviceCode is the device authorization response (RFC 8628).
type deviceCode struct {
	DeviceCode      string `json:"device_code"`
	UserCode        string `json:"user_code"`
	VerificationURI string `json:"verification_uri"`
	Interval        int    `json:"interval"`
	ExpiresIn       int    `json:"expires_in"`
}

// tokenResponse is the token endpoint's answer to one poll.
type tokenResponse struct {
	AccessToken string `json:"access_token"`
	Error       string `json:"error"`
	Description string `json:"error_description"`
}

// login asks for a device code, shows it, and polls the token endpoint
// until the person approves the code on the server's device page.
func (c *cli) login(ctx context.Context) error {
	var dc deviceCode
	if err := c.postForm(ctx, "/login/device/code", url.Values{
		"client_id": {clientID},
		"scope":     {"errands:read errands:write"},
	}, &dc); err != nil {
		return fmt.Errorf("asking for a device code: %w", err)
	}
	fmt.Printf("Open %s and enter the code %s\n", dc.VerificationURI, dc.UserCode)

	interval := 5 * time.Second
	if dc.Interval > 0 {
		interval = time.Duration(dc.Interval) * time.Second
	}
	deadline := time.Now().Add(time.Duration(dc.ExpiresIn) * time.Second)
	for time.Now().Before(deadline) {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(interval):
		}
		var tok tokenResponse
		if err := c.postForm(ctx, "/login/oauth/access_token", url.Values{
			"grant_type":  {"urn:ietf:params:oauth:grant-type:device_code"},
			"device_code": {dc.DeviceCode},
			"client_id":   {clientID},
		}, &tok); err != nil {
			return err
		}
		switch tok.Error {
		case "":
			return storeToken(tok.AccessToken)
		case "authorization_pending":
		case "slow_down":
			interval += 5 * time.Second
		default:
			return fmt.Errorf("%s: %s", tok.Error, tok.Description)
		}
	}
	return errors.New("the device code expired; run errands login again")
}

func storeToken(token string) error {
	p := tokenPath()
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	if err := os.WriteFile(p, []byte(token), 0o600); err != nil {
		return err
	}
	fmt.Printf("Signed in. The token is in %s\n", p)
	return nil
}

// postForm posts a form and decodes the JSON answer, whatever its status:
// the token endpoint answers a pending poll with 400 and an error field.
func (c *cli) postForm(ctx context.Context, path string, form url.Values, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.api+path, strings.NewReader(form.Encode()))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	return json.NewDecoder(resp.Body).Decode(out)
}

// call sends an API request with the bearer token and returns the body of
// a 2xx response.
func (c *cli) call(ctx context.Context, method, path string, body any) ([]byte, error) {
	var rdr io.Reader = http.NoBody
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		rdr = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.api+path, rdr)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+c.token)
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode >= http.StatusMultipleChoices {
		return nil, fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(data)))
	}
	return data, nil
}

func (c *cli) list(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("list", flag.ContinueOnError)
	hh := fs.Int64("household", 0, "household ID")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *hh == 0 {
		return errors.New("list needs -household ID")
	}
	data, err := c.call(ctx, http.MethodGet, "/api/v1/households/"+strconv.FormatInt(*hh, 10)+"/tasks", nil)
	if err != nil {
		return err
	}
	var out struct {
		Items []struct {
			ID      int64  `json:"id"`
			Title   string `json:"title"`
			Status  string `json:"status"`
			Overdue bool   `json:"overdue"`
		} `json:"items"`
		NextCursor string `json:"next_cursor"`
	}
	if err := json.Unmarshal(data, &out); err != nil {
		return err
	}
	for _, t := range out.Items {
		mark := ""
		if t.Overdue {
			mark = " [overdue]"
		}
		fmt.Printf("%d  %-6s %s%s\n", t.ID, t.Status, t.Title, mark)
	}
	if out.NextCursor != "" {
		fmt.Printf("(more after %s)\n", out.NextCursor)
	}
	return nil
}

func (c *cli) add(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("add", flag.ContinueOnError)
	hh := fs.Int64("household", 0, "household ID")
	title := fs.String("title", "", "task title")
	amount := fs.Int64("amount", 0, "amount in cents")
	due := fs.String("due", "", "due date, for example 2026-12-01")
	recur := fs.String("recur", "", `recurrence, for example "every Monday"`)
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *hh == 0 || *title == "" {
		return errors.New("add needs -household ID and -title TEXT")
	}
	body := map[string]any{"title": *title}
	if *amount != 0 {
		body["amount_cents"] = *amount
	}
	if *due != "" {
		body["due_date"] = *due
	}
	if *recur != "" {
		body["recurrence"] = *recur
	}
	data, err := c.call(ctx, http.MethodPost, "/api/v1/households/"+strconv.FormatInt(*hh, 10)+"/tasks", body)
	if err != nil {
		return err
	}
	fmt.Println("created:", strings.TrimSpace(string(data)))
	return nil
}

func (c *cli) done(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("done", flag.ContinueOnError)
	task := fs.Int64("task", 0, "task ID")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *task == 0 {
		return errors.New("done needs -task ID")
	}
	if _, err := c.call(ctx, http.MethodPost, "/api/v1/tasks/"+strconv.FormatInt(*task, 10)+"/complete", nil); err != nil {
		return err
	}
	fmt.Printf("task %d done\n", *task)
	return nil
}
