package authhttp

import (
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	auth "tensile.tools/auth"
)

// ApprovalHeader carries an approval ID on an agent's retry.
const ApprovalHeader = "Tensile-Approval"

// WithApprovalURL sets the page where a human reviews an approval: the
// approval's ID is appended to prefix, for example "/approve/" gives
// "/approve/apr_…". Challenges carry the result as approval.url. A prefix
// that starts with "/" is joined to the first origin from [WithOrigins],
// so the agent gets an absolute link it can show the person; the
// request's Host header is never used. Without this option, challenges
// carry the URL from auth.WithApprovalURL.
func WithApprovalURL(prefix string) Option { return func(c *config) { c.approve = prefix } }

// WithApprovalWait caps how long [Approvable] holds an agent's retry for
// the person's decision, and the wait that a refusal tells the agent to
// ask for. A Prefer header that asks for longer waits limit. limit is cut
// to [auth.MaxApprovalWait]; 0 or less turns waiting off, and the refusal
// tells the agent to retry after the seconds in Retry-After instead.
// Without this option the cap is auth.MaxApprovalWait.
//
// Set it below the idle timeout of every proxy in front of the
// application, and below the longest a request may run on the platform,
// for example a serverless function's limit.
func WithApprovalWait(limit time.Duration) Option {
	return func(c *config) { c.approvalWait, c.approvalWaitSet = min(max(limit, 0), auth.MaxApprovalWait), true }
}

// approvalWaitCap returns the cap from [WithApprovalWait], or
// auth.MaxApprovalWait without it.
func (c *config) approvalWaitCap() time.Duration {
	if c.approvalWaitSet {
		return c.approvalWait
	}
	return auth.MaxApprovalWait
}

// Approvable is [RequireNeed] that turns a dead end for an agent into an
// approval its human can grant. A principal that meets n passes. An agent
// that doesn't gets the human_required problem with challenge.approval:
// an approval for the action that describe returns, which its human
// approves with one passkey tap. The agent retries the same request with
// the approval's ID in the Tensile-Approval header, and the route runs
// once if the approval is for this agent and this exact action.
//
// A retry with the header Prefer: wait=N is held until the person
// decides, for at most N seconds and at most the cap from
// [WithApprovalWait], 60 seconds by default. The refusal's fix and
// challenge.approval.wait_hint offer the smallest of that cap and the
// seconds until the approval expires, and offer no wait when the cap is 0.
//
// n.ApprovalTTL sets how long the approval waits for the person and then
// for the agent, 5 minutes by default and at most 24 hours. Approvable
// panics when it is outside [auth.MinApprovalTTL] to [auth.MaxApprovalTTL].
//
// describe must return the action from the request alone, for example the
// method, the resource from the path, and the parameters that matter, so
// the retry produces the same digest. Read the body there only if the
// handler re-reads it from a copy.
func Approvable(n auth.Need, describe func(*http.Request) auth.Action) func(http.Handler) http.Handler {
	checkApprovalTTL(n.ApprovalTTL)
	return func(next http.Handler) http.Handler {
		require := RequireNeed(n)(next)
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			p, ok := auth.FromContext(r.Context())
			svc, hasSvc := r.Context().Value(serviceKey{}).(*auth.Service)
			if !ok || !hasSvc || !p.IsAgent() || p.Unclaimed() {
				require.ServeHTTP(w, r)
				return
			}
			need := n
			if need.Action == "" {
				need.Action = needAction(r)
			}
			if svc.Meets(r.Context(), p, need) {
				next.ServeHTTP(w, r)
				return
			}
			// An approval stands in only for what a person adds: the agent
			// must meet the rest itself, such as its scopes and the
			// recovery hold.
			if err := svc.RequireAgentPart(r.Context(), p, need); err != nil {
				Error(w, r, err)
				return
			}
			act := describe(r)
			if id := r.Header.Get(ApprovalHeader); id != "" {
				if live, ok := redeem(w, r, svc, id, act, need); ok {
					next.ServeHTTP(w, r.WithContext(auth.WithPrincipal(r.Context(), live)))
				}
				return
			}
			askForApproval(w, r, svc, p, need, act)
		})
	}
}

// redeem spends approval id for act, waiting first when the request
// prefers to, and returns the agent's principal as it authenticated again
// just before the redeem, so a token revoked during the wait never runs
// the route. Otherwise it has written the refusal, or the client is gone.
func redeem(w http.ResponseWriter, r *http.Request, svc *auth.Service, id string, act auth.Action, need auth.Need) (auth.Principal, bool) {
	c := configFrom(r)
	raw, _ := c.extract(r)
	limit := c.approvalWaitCap()
	live, err := svc.RedeemApprovalWait(r.Context(), raw, id, act, need, min(PreferWait(r), limit))
	switch {
	case err == nil:
		return live, true
	case r.Context().Err() != nil:
	case errors.Is(err, auth.ErrApprovalPending) && limit < auth.MaxApprovalWait:
		// The library's fix offers a 60-second wait, which this
		// application doesn't hold.
		p := auth.Describe(err)
		p.Fix = pendingFix(int(limit / time.Second))
		WriteProblem(w, r, p)
	default:
		Error(w, r, err)
	}
	return auth.Principal{}, false
}

// pendingFix tells an agent whose approval is still pending how to retry
// when the application holds a retry for at most wait seconds.
func pendingFix(wait int) string {
	if wait <= 0 {
		return "Wait for the person to approve, then retry after the seconds in Retry-After."
	}
	return "Wait for the person to approve, then try again. To wait in one request, retry with the header Prefer: wait=" + strconv.Itoa(wait) + "."
}

// askForApproval records the refusal, requests an approval for act, and
// writes the refusal's problem with the approval in its challenge.
func askForApproval(w http.ResponseWriter, r *http.Request, svc *auth.Service, p auth.Principal, need auth.Need, act auth.Action) {
	refusal := svc.Require(r.Context(), p, need)
	a, err := svc.RequestApproval(r.Context(), p, act, need)
	if err != nil {
		Error(w, r, err)
		return
	}
	prob := auth.Describe(refusal)
	var ref *auth.Refusal
	if !errors.As(refusal, &ref) || prob.Challenge == nil {
		prob = auth.Describe(&auth.Refusal{Code: auth.CodeHumanRequired, Need: need})
	}
	expires := int(a.ExpiresAt.Sub(svc.Runtime().Now()).Round(time.Second) / time.Second)
	wait := 0
	if limit := int(configFrom(r).approvalWaitCap() / time.Second); limit > 0 {
		wait = max(1, min(limit, expires))
	}
	link := approvalURL(r, &a)
	prob.Fix = approvalFix(link, a.ID, wait)
	prob.Challenge.Approval = &auth.ChallengeApproval{ID: a.ID, URL: link, Summary: act.Summary, ExpiresInSeconds: expires}
	if wait > 0 {
		prob.Challenge.Approval.WaitHint = "wait=" + strconv.Itoa(wait)
	}
	WriteProblem(w, r, prob)
}

// PreferWait returns the wait that r's Prefer header asks for, as
// "wait=<seconds>" (RFC 7240, section 4.3), at most
// [auth.MaxApprovalWait], or 0 when it asks for none or the value isn't a
// positive whole number. Only the first wait preference counts.
func PreferWait(r *http.Request) time.Duration {
	for _, v := range r.Header.Values("Prefer") {
		for pref := range strings.SplitSeq(v, ",") {
			pref, _, _ = strings.Cut(pref, ";")
			name, val, ok := strings.Cut(strings.TrimSpace(pref), "=")
			if !ok || !strings.EqualFold(strings.TrimSpace(name), "wait") {
				continue
			}
			n, err := strconv.Atoi(strings.Trim(strings.TrimSpace(val), `"`))
			if err != nil || n <= 0 {
				return 0
			}
			return min(time.Duration(min(n, 3600))*time.Second, auth.MaxApprovalWait)
		}
	}
	return 0
}

// approvalURL returns the link to approval a for the challenge: the
// prefix from [WithApprovalURL] when it is absolute, else a's URL from
// auth.WithApprovalURL, else the prefix joined to the first configured
// origin, else the prefix alone. It never reads the request's Host, which
// the agent controls.
func approvalURL(r *http.Request, a *auth.Approval) string {
	c := configFrom(r)
	switch {
	case c.approve == "":
		return a.URL
	case !strings.HasPrefix(c.approve, "/") || strings.HasPrefix(c.approve, "//"):
		return c.approve + a.ID
	case a.URL != "":
		return a.URL
	case len(c.origins) > 0:
		return strings.TrimSuffix(c.origins[0], "/") + c.approve + a.ID
	}
	return c.approve + a.ID
}

// approvalFix tells the agent what to do with a pending approval: retry
// with a Prefer header that waits up to wait seconds, or, when wait is 0,
// retry as Retry-After says.
func approvalFix(link, id string, wait int) string {
	retry := "retry with the header " + ApprovalHeader + ": " + id + ". While it answers approval_pending, retry after the seconds in Retry-After."
	if wait > 0 {
		n := strconv.Itoa(wait)
		retry = "retry with the header " + ApprovalHeader + ": " + id + " and the header Prefer: wait=" + n +
			". The request waits up to " + n + " seconds for the person's decision. If it answers approval_pending, retry it."
	}
	if link == "" {
		return "Ask the person responsible for this agent to approve it, then " + retry
	}
	return "Show the person this link: " + link + ". Then " + retry
}

// checkApprovalTTL panics for an ApprovalTTL that RequestApproval would
// refuse, so the mistake shows when the route is registered.
func checkApprovalTTL(t time.Duration) {
	if t != 0 && (t < auth.MinApprovalTTL || t > auth.MaxApprovalTTL) {
		panic(fmt.Sprintf("authhttp: Approvable: ApprovalTTL must be 0 or %v to %v, not %v", auth.MinApprovalTTL, auth.MaxApprovalTTL, t))
	}
}
