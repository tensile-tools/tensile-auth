package main

// pay.go: the agent's side of an approval. It asks, shows the person the
// link, and holds one retry open until they decide.

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// problem is the part of an RFC 9457 problem that pay reads.
type problem struct {
	Code      string `json:"code"`
	Title     string `json:"title"`
	Detail    string `json:"detail"`
	Fix       string `json:"fix"`
	Challenge *struct {
		Approval *approvalChallenge `json:"approval"`
	} `json:"challenge"`
}

// approvalChallenge is challenge.approval of a human_required problem.
type approvalChallenge struct {
	ID        string `json:"id"`
	URL       string `json:"url"`
	Summary   string `json:"summary"`
	ExpiresIn int    `json:"expires_in"`
	WaitHint  string `json:"wait_hint"`
}

func (p *problem) String() string {
	s := p.Title
	if p.Detail != "" {
		s += ": " + p.Detail
	}
	if p.Fix != "" {
		s += " " + p.Fix
	}
	return s
}

// waitClient outlives the server's 60-second hold.
var waitClient = &http.Client{Timeout: 90 * time.Second}

func (c *cli) pay(ctx context.Context, args []string, out io.Writer) error {
	fs := flag.NewFlagSet("pay", flag.ContinueOnError)
	task := fs.Int64("task", 0, "task ID")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *task == 0 && fs.NArg() == 1 {
		n, err := strconv.ParseInt(fs.Arg(0), 10, 64)
		if err != nil {
			return fmt.Errorf("pay needs a task ID, not %q", fs.Arg(0))
		}
		*task = n
	}
	if *task == 0 {
		return errors.New("pay needs a task ID, for example errands pay 7")
	}
	path := "/api/v1/tasks/" + strconv.FormatInt(*task, 10) + "/paid"
	status, body, err := c.send(ctx, c.http, path, nil)
	if err != nil {
		return err
	}
	if status == http.StatusOK {
		fmt.Fprintf(out, "Task %d is paid.\n", *task)
		return nil
	}
	var p problem
	if json.Unmarshal(body, &p) != nil || p.Challenge == nil || p.Challenge.Approval == nil {
		return fmt.Errorf("HTTP %d: %s", status, strings.TrimSpace(string(body)))
	}
	a := p.Challenge.Approval
	fmt.Fprintf(out, "This needs your approval: %s\n\nApprove it here: %s\n\n", a.Summary, a.URL)
	if q, qerr := encodeQR(a.URL); qerr == nil && a.URL != "" {
		fmt.Fprint(out, q.terminal())
	}
	return c.waitForApproval(ctx, out, path, *task, a)
}

// waitForApproval retries with the approval until the person decides or
// it expires. Each retry asks the server to hold it, so there is no
// polling while the person reads the page.
func (c *cli) waitForApproval(ctx context.Context, out io.Writer, path string, task int64, a *approvalChallenge) error {
	wait := a.WaitHint
	if wait == "" {
		wait = "wait=60"
	}
	header := http.Header{"Tensile-Approval": {a.ID}, "Prefer": {wait}}
	deadline := time.Now().Add(time.Duration(a.ExpiresIn) * time.Second)
	fmt.Fprintf(out, "\nWaiting for you to approve it, for up to %s...\n", time.Duration(a.ExpiresIn)*time.Second)
	for {
		start := time.Now()
		status, body, err := c.send(ctx, waitClient, path, header)
		if err != nil {
			return err
		}
		if status == http.StatusOK {
			fmt.Fprintf(out, "Approved. Task %d is paid.\n", task)
			return nil
		}
		var p problem
		if json.Unmarshal(body, &p) != nil {
			return fmt.Errorf("HTTP %d: %s", status, strings.TrimSpace(string(body)))
		}
		switch {
		case p.Code == "approval_denied":
			return errors.New("you declined the payment; the task isn't paid")
		case p.Code != "approval_pending":
			return fmt.Errorf("HTTP %d: %s", status, p.String())
		case !time.Now().Before(deadline):
			return errors.New("the approval expired; run errands pay again")
		}
		// A server that didn't hold the retry, for example because the
		// agent holds too many waits, gets a pause before the next one.
		if time.Since(start) < time.Second {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(2 * time.Second):
			}
		}
	}
}

// send posts to path with the bearer token and the extra headers, and
// returns the status and the body whatever the status.
func (c *cli) send(ctx context.Context, client *http.Client, path string, header http.Header) (status int, body []byte, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.api+path, http.NoBody)
	if err != nil {
		return 0, nil, err
	}
	for k, v := range header {
		req.Header[k] = v
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	body, err = io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	return resp.StatusCode, body, err
}
