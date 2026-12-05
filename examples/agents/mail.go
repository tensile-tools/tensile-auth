package main

// mail.go prints the app's email to the console, so the example runs
// without a mail server.

import (
	"context"
	"database/sql"
	"fmt"
	"io"
	"sync"
	"time"

	auth "tensile.tools/auth"

	"tensile.tools/auth/password"
)

// consoleMailer prints email, such as invites and password codes, to out
// instead of sending it.
type consoleMailer struct {
	mu  sync.Mutex
	out io.Writer
}

// Send prints one message.
func (m *consoleMailer) Send(to, subject, body string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	fmt.Fprintf(m.out, "\n========== EMAIL ==========\nTo:      %s\nSubject: %s\n\n%s===========================\n", to, subject, body)
}

// password prints the mail of the password factor: a sign-up
// confirmation or a reset, with its code and its link token.
func (m *consoleMailer) password(_ context.Context, msg password.Message) error {
	m.Send(msg.To, string(msg.Kind), fmt.Sprintf("Code: %s (valid for %s)\nLink token: %s\n",
		msg.Code.Reveal(), msg.ValidFor(), msg.Token.Reveal()))
	return nil
}

// notifyByMail tells the person that their agent asked for an approval,
// with the summary and the link, by email: printed to the console here.
// A person who signed up with a passkey alone has no address, and the
// request waits in their inbox at /account.
func notifyByMail(appDB *sql.DB, mail *consoleMailer) auth.ApprovalNotifier {
	return func(ctx context.Context, a auth.Approval, url string) error {
		var email sql.NullString
		err := appDB.QueryRowContext(ctx, `SELECT email FROM persons WHERE auth_id = ?`, string(a.User)).Scan(&email)
		if err != nil || !email.Valid || email.String == "" {
			return err
		}
		mail.Send(email.String, "Approve: "+a.Action.Summary, fmt.Sprintf(
			"Your agent asks: %s\n\nReview it and approve with your passkey:\n%s\n\nThe request expires at %s.\n",
			a.Action.Summary, url, a.ExpiresAt.Format(time.Kitchen)))
		return nil
	}
}
