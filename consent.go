package auth

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
)

// EventOAuthConsented records that a human approved an OAuth client's
// authorization request on the consent page. Factor names the client;
// Detail holds the client kind, redirect URI, resource, and granted
// scopes as JSON.
const EventOAuthConsented EventKind = "oauth_consented"

// Consent is what a human approved on an OAuth consent page.
type Consent struct {
	// Client is the OAuth client ID. Required.
	Client string
	// ClientKind says where the client came from, for example
	// "metadata_document".
	ClientKind string
	// RedirectURI is where the approval goes.
	RedirectURI string
	// Resource is the resource (RFC 8707) the tokens are for, or empty.
	Resource string
	// Scopes the approval grants.
	Scopes []string
}

// consentDetail is the JSON in an oauth_consented event's Detail.
type consentDetail struct {
	ClientKind  string   `json:"client_kind,omitempty"`
	RedirectURI string   `json:"redirect_uri"`
	Resource    string   `json:"resource,omitempty"`
	Scopes      []string `json:"scopes"`
}

// Limits of the fields of a recorded consent.
const (
	maxRedirectURILen = 2000
	maxConsentScopes  = 100
)

// RecordConsent records that the human behind who approved an OAuth
// client's request, as an oauth_consented event in the audit log. The
// oauth package calls it before it issues the authorization code, and
// fails the approval when it returns an error. A consent is a record
// only: the provider never skips a consent page because of an earlier
// one.
func (s *Service) RecordConsent(ctx context.Context, who Principal, c Consent) error {
	if who.Kind != SessionHuman || who.Session == "" {
		return fmt.Errorf("%w: only a human session can consent", ErrInvalidInput)
	}
	if err := validateClient(c.Client); err != nil {
		return err
	}
	if len(c.RedirectURI) > maxRedirectURILen || len(c.Resource) > maxResourceLen || len(c.Scopes) > maxConsentScopes {
		return fmt.Errorf("%w: consent fields are too long", ErrInvalidInput)
	}
	scopes := slices.Clone(c.Scopes)
	if scopes == nil {
		scopes = []string{}
	}
	detail, err := json.Marshal(consentDetail{
		ClientKind: cleanField(c.ClientKind), RedirectURI: c.RedirectURI, Resource: c.Resource, Scopes: scopes,
	})
	if err != nil {
		return fmt.Errorf("auth: encoding a consent: %w", err)
	}
	ev := Event{
		Client: ClientFrom(ctx), Actor: ActorFrom(ctx), Kind: EventOAuthConsented, At: s.now(),
		User: who.User, Session: who.Session, Factor: c.Client, Detail: string(detail),
	}
	if err := s.store.RecordEvent(ctx, ev); err != nil {
		return storeErr("record consent", err)
	}
	s.emit(ctx, ev)
	return nil
}

// EventOAuthClientRegistered records a dynamic client registration (RFC
// 7591). Factor names the new client; Detail holds its name,
// application type, and redirect URIs as JSON.
const EventOAuthClientRegistered EventKind = "oauth_client_registered"

// ClientRegistration describes a client that registered itself.
type ClientRegistration struct {
	Client          string
	Name            string
	ApplicationType string
	RedirectURIs    []string
}

// RecordClientRegistration records a dynamic client registration as an
// oauth_client_registered event. The oauth package calls it.
func (s *Service) RecordClientRegistration(ctx context.Context, r ClientRegistration) error {
	if err := validateClient(r.Client); err != nil {
		return err
	}
	detail, err := json.Marshal(struct {
		Name            string   `json:"name"`
		ApplicationType string   `json:"application_type"`
		RedirectURIs    []string `json:"redirect_uris"`
	}{cleanField(r.Name), cleanField(r.ApplicationType), r.RedirectURIs})
	if err != nil {
		return fmt.Errorf("auth: encoding a registration: %w", err)
	}
	ev := Event{
		Client: ClientFrom(ctx), Kind: EventOAuthClientRegistered, At: s.now(), Factor: r.Client, Detail: string(detail),
	}
	if err := s.store.RecordEvent(ctx, ev); err != nil {
		return storeErr("record client registration", err)
	}
	s.emit(ctx, ev)
	return nil
}
