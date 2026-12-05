package password

import (
	"context"
	"fmt"
	"io"
	"sync"
	"time"

	auth "tensile.tools/auth"
)

// Mailer sends the messages the package asks for. The library sends no
// mail itself.
//
// Send must return without waiting for delivery, for example by queuing
// the message: every flow before identification calls it exactly once, so
// a mailer that blocks on one kind of message reveals which path ran. An
// error never changes the answer the caller gets; the library logs it.
type Mailer interface {
	Send(ctx context.Context, m Message) error
}

// MailerFunc adapts a function to a [Mailer].
type MailerFunc func(context.Context, Message) error

// Send calls f.
func (f MailerFunc) Send(ctx context.Context, m Message) error { return f(ctx, m) }

// MessageKind says which message to send.
type MessageKind string

// Message kinds. Notices carry no code. MessageNoAccount,
// MessageSignUpClosed, and MessageAddressInUse go to an address without
// an account in that flow; an application may drop them, in the same
// time.
const (
	// MessageVerify carries a code that confirms the account's address.
	MessageVerify MessageKind = "verify"
	// MessageConfirmSignUp carries a code that confirms a sign-up's
	// address before the account exists.
	MessageConfirmSignUp MessageKind = "confirm_sign_up"
	// MessageAccountExists tells the verified holder that someone signed
	// up with their address.
	MessageAccountExists MessageKind = "account_exists"
	// MessageSignUpClosed tells the address that sign-up is closed.
	MessageSignUpClosed MessageKind = "sign_up_closed"
	// MessageReset carries a code that resets the password.
	MessageReset MessageKind = "reset"
	// MessageResetUnverified tells an unconfirmed address that it can't
	// reset a password.
	MessageResetUnverified MessageKind = "reset_unverified"
	// MessageResetNoPassword tells a verified address that its account has
	// no password.
	MessageResetNoPassword MessageKind = "reset_no_password"
	// MessageNoAccount tells an address that it has no account.
	MessageNoAccount MessageKind = "no_account"
	// MessageConfirmAdd carries a code that confirms an address for a new
	// password.
	MessageConfirmAdd MessageKind = "confirm_add"
	// MessageConfirmChange carries a code that confirms a new address.
	MessageConfirmChange MessageKind = "confirm_change"
	// MessageAddressInUse tells the verified holder that another account
	// named their address.
	MessageAddressInUse MessageKind = "address_in_use"
	// MessageChangeRequested tells the old verified address that a change
	// to Other was requested.
	MessageChangeRequested MessageKind = "change_requested"
	// MessageEmailChanged tells the old verified address that the address
	// changed to Other.
	MessageEmailChanged MessageKind = "email_changed"
	// MessagePasswordChanged, MessagePasswordResetDone,
	// MessagePasswordAdded, and MessagePasswordRemoved tell the verified
	// address that the change happened.
	MessagePasswordChanged   MessageKind = "password_changed"
	MessagePasswordResetDone MessageKind = "password_reset_done"
	MessagePasswordAdded     MessageKind = "password_added"
	MessagePasswordRemoved   MessageKind = "password_removed"
)

// Message is one message to send. A message that carries a code carries
// it twice: as a link, for the person who opens the mail on any device,
// and as a typed code, for the person who types it on the device that
// started the flow. A good email shows the typed code in large type, says
// how long both work in plain words ([Message.ValidFor]), says what the
// code does ([Message.CodePurpose]) and [NeverShare] next to it, and then
// gives the link. A reset message carries a typed code only when a
// browser the account already trusts asked for it.
type Message struct {
	Kind MessageKind
	// To is the address as the person entered it.
	To string
	// User is the account, or empty when To has no account.
	User auth.UserID
	// Link is Config.Links' page with the link code in its fragment, or
	// zero for a notice or without Config.Links.
	Link Secret
	// Token is the link code, or zero for a notice. Without Config.Links,
	// build the link from it: put it in the URL fragment, for example
	// https://app.example/confirm#code=…, so browsers don't send it to
	// servers or in Referer.
	Token Secret
	// Code is the typed code, formatted as ABCD-EFGH, or zero for a notice,
	// for a reset that a browser the account doesn't trust asked for, and
	// for a reset an administrator started. It works only on the device that started the
	// flow, and dies after 5 wrong guesses.
	Code Secret
	// ExpiresAt is when Link, Token, and Code stop working.
	ExpiresAt time.Time
	// Other is the other address of an address change.
	Other string
	// ttl is how long the code was issued for.
	ttl time.Duration
}

// NeverShare is the warning every email with a typed code shows next to
// the code.
const NeverShare = "Never share this code. We will never ask you for it."

// CodePurpose says what the message's typed code does, in plain words, for
// example "This code resets your password." Show it, with [NeverShare],
// next to the code. It is empty for a message without a typed code.
func (m Message) CodePurpose() string {
	if m.Code.IsZero() {
		return ""
	}
	switch m.Kind {
	case MessageReset:
		return "This code resets your password."
	case MessageConfirmAdd:
		return "This code confirms your email address and adds your password."
	case MessageVerify, MessageConfirmSignUp, MessageConfirmChange:
		return "This code confirms your email address."
	case MessageAccountExists, MessageSignUpClosed, MessageResetUnverified, MessageResetNoPassword, MessageNoAccount,
		MessageAddressInUse, MessageChangeRequested, MessageEmailChanged, MessagePasswordChanged,
		MessagePasswordResetDone, MessagePasswordAdded, MessagePasswordRemoved:
		return "" // notices carry no code
	}
	return ""
}

// ValidFor says how long the message's code works, in plain words, for
// example "24 hours" or "10 minutes", rounded down to whole minutes,
// hours, or days. It is empty for a notice.
func (m Message) ValidFor() string {
	if m.Token.IsZero() || m.ExpiresAt.IsZero() {
		return ""
	}
	return validFor(m.ttl)
}

func validFor(d time.Duration) string {
	unit := func(n int64, word string) string {
		if n == 1 {
			return "1 " + word
		}
		return fmt.Sprintf("%d %ss", n, word)
	}
	switch {
	case d >= 48*time.Hour && d%(24*time.Hour) == 0:
		return unit(int64(d/(24*time.Hour)), "day")
	case d >= time.Hour:
		return unit(int64(d/time.Hour), "hour")
	default:
		return unit(max(int64(d/time.Minute), 1), "minute")
	}
}

// devMailer prints messages for development.
type devMailer struct {
	mu sync.Mutex
	w  io.Writer
}

// DevMailer returns a mailer that prints each message and its code to w.
// It is for development only: [New] refuses it unless the service has
// auth.WithDevTools.
func DevMailer(w io.Writer) Mailer { return &devMailer{w: w} }

// Send prints m.
func (d *devMailer) Send(_ context.Context, m Message) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	line := fmt.Sprintf("password: %s to %s", m.Kind, m.To)
	if m.Other != "" {
		line += " (other address " + m.Other + ")"
	}
	if !m.Token.IsZero() {
		line += fmt.Sprintf(": valid for %s, until %s", m.ValidFor(), m.ExpiresAt.Format(time.RFC3339))
		if !m.Code.IsZero() {
			line += ", code " + m.Code.Reveal() + " (" + m.CodePurpose() + " " + NeverShare + ")"
		}
		if !m.Link.IsZero() {
			line += ", link " + m.Link.Reveal()
		} else {
			line += ", link code " + m.Token.Reveal()
		}
	}
	_, err := fmt.Fprintln(d.w, line)
	return err
}
