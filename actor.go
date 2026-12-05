package auth

import "context"

// Actor is who made a change on someone else's behalf, for example an
// administrator who revoked a user's session. Events record it in
// [Event.Actor]. It's empty when the user, or the library, made the
// change.
type Actor struct {
	User    UserID
	Agent   AgentID
	Session SessionID
}

// IsZero reports whether a is empty.
func (a Actor) IsZero() bool { return a == Actor{} }

type actorKey struct{}

// WithActor returns a copy of ctx that names p as the actor of every
// change made with it, such as an administrator revoking someone else's
// session. The service and the factor packages copy the actor into every
// event they record, in the same transaction as the change.
func WithActor(ctx context.Context, p Principal) context.Context {
	return context.WithValue(ctx, actorKey{}, Actor{User: p.User, Agent: p.Agent, Session: p.Session})
}

// ActorFrom returns the actor set by [WithActor], or the zero Actor.
func ActorFrom(ctx context.Context) Actor {
	if a, ok := ctx.Value(actorKey{}).(Actor); ok {
		return a
	}
	return Actor{}
}
