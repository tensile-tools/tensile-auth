package auth

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"slices"
	"strings"
	"time"

	"tensile.tools/auth/internal/token"
)

// Device Bound Session Credentials (DBSC) bind a browser session to a key
// the browser keeps in hardware, such as a TPM or the Secure Enclave. The
// session cookie then lives only minutes; to get a new one, the browser
// signs a challenge with that key. A stolen cookie stops working within
// minutes, and can't be renewed on another device. Browsers without DBSC
// ignore it and keep a plain session cookie.
//
// The service holds the protocol's state and checks its proofs; package
// authhttp serves the endpoints and headers.

// DefaultDeviceBoundLifetime is how long a device-bound session's token
// works before the browser must prove its key again.
const DefaultDeviceBoundLifetime = 10 * time.Minute

// DeviceBinding is a session bound to a browser's key.
type DeviceBinding struct {
	// ID is the DBSC session identifier the browser sends back on refresh.
	// It isn't a secret: refreshing needs the key.
	ID string
	// Session is the bound session.
	Session SessionID
	// User is its user.
	User UserID
}

// ErrDeviceProof means a DBSC proof didn't verify: a malformed token, a
// bad signature, an unknown or used challenge, or an unknown binding. The
// browser ends the device-bound session; the person signs in again.
var ErrDeviceProof = NewError("auth: device proof rejected", Problem{
	Status: 401, Code: "device_proof_rejected", Title: "Sign in again",
	Fix: "This device couldn't prove it holds the session's key. Sign in again.",
})

// EventDeviceBound records a session bound to a browser key,
// EventDeviceRefreshed a token reissued after a proof of that key, and
// EventDeviceUnbound a binding ended after a proof of that key, when DBSC
// was turned off.
const (
	EventDeviceBound     EventKind = "device_bound"
	EventDeviceRefreshed EventKind = "device_refreshed"
	EventDeviceUnbound   EventKind = "device_unbound"
)

const (
	ceremonyDeviceChallenge = "auth.dbsc_challenge"
	ceremonyDeviceBinding   = "auth.dbsc_binding"
	ceremonyDeviceSession   = "auth.dbsc_session"
	ceremonyDeviceOffered   = "auth.dbsc_offered"
	deviceChallengeTTL      = 5 * time.Minute
	maxDeviceProof          = 8 << 10
)

type deviceBindingData struct {
	Session SessionID       `json:"session"`
	JWK     json.RawMessage `json:"jwk"`
}

func deviceKey(kind, id string) [32]byte {
	return sha256.Sum256([]byte("dbsc\x00" + kind + "\x00" + id))
}

// Challenge purposes. They live in separate namespaces, so a challenge
// issued for a refresh can never register a binding.
const (
	challengeRegister = "register"
	challengeRefresh  = "refresh"
)

// RegistrationChallenge returns a fresh challenge for binding the session
// behind p, which the registration proof must carry. It refuses a session
// that is already bound, so a stolen cookie can't move the session to
// another key. The challenge works once and expires after 5 minutes.
func (s *Service) RegistrationChallenge(ctx context.Context, p Principal) (string, error) {
	if p.Kind != SessionHuman || p.Session == "" || p.IsAgent() {
		return "", fmt.Errorf("%w: only a human session can be bound", ErrInvalidInput)
	}
	fs, ok := s.store.(FactorStore)
	if !ok {
		return "", ErrDeviceProof
	}
	switch bound, err := s.DeviceBound(ctx, p.Session); {
	case err != nil:
		return "", err
	case bound:
		return "", ErrDeviceProof
	}
	// At most one registration challenge per session, ever: with the
	// challenge single-use, only one binding can then succeed, however
	// many requests race.
	offered := Ceremony{ID: deviceKey("offered", string(p.Session)), Kind: ceremonyDeviceOffered, User: p.User, ExpiresAt: p.ExpiresAt}
	switch err := fs.PutCeremony(ctx, offered); {
	case errors.Is(err, ErrConflict):
		return "", ErrDeviceProof
	case err != nil:
		return "", fmt.Errorf("auth: recording a binding offer: %w", err)
	}
	return s.deviceChallenge(ctx, challengeRegister, string(p.Session))
}

// RefreshChallenge returns a fresh challenge for refreshing bindingID,
// which the refresh proof must carry. It returns [ErrDeviceProof] for a
// binding that doesn't exist or is no longer its session's binding.
func (s *Service) RefreshChallenge(ctx context.Context, bindingID string) (string, error) {
	if _, _, err := s.currentBinding(ctx, bindingID); err != nil {
		return "", err
	}
	return s.deviceChallenge(ctx, challengeRefresh, bindingID)
}

func (s *Service) deviceChallenge(ctx context.Context, purpose, scope string) (string, error) {
	fs, ok := s.store.(FactorStore)
	if !ok || scope == "" {
		return "", fmt.Errorf("%w: device binding needs a FactorStore and a scope", ErrInvalidInput)
	}
	scope = purpose + "\x00" + scope
	var b [24]byte
	if _, err := io.ReadFull(s.rand, b[:]); err != nil {
		return "", fmt.Errorf("auth: generating a device challenge: %w", err)
	}
	ch := base64.RawURLEncoding.EncodeToString(b[:])
	c := Ceremony{ID: deviceKey("challenge", scope+"\x00"+ch), Kind: ceremonyDeviceChallenge, Binding: scope, ExpiresAt: s.now().Add(deviceChallengeTTL)}
	if err := fs.PutCeremony(ctx, c); err != nil {
		return "", fmt.Errorf("auth: storing a device challenge: %w", err)
	}
	return ch, nil
}

// BindDevice binds the human session behind p to the key in proof, the
// registration JWT the browser sent in Secure-Session-Response, which must
// carry a challenge from [Service.RegistrationChallenge] for p's session. It
// rotates the session's token, so a cookie copied before the binding
// stops working, and returns the binding and the new token.
func (s *Service) BindDevice(ctx context.Context, p Principal, proof string) (DeviceBinding, Token, error) {
	fs, ok := s.store.(FactorStore)
	if !ok || p.Kind != SessionHuman || p.Session == "" || p.IsAgent() {
		return DeviceBinding{}, Token{}, ErrDeviceProof
	}
	switch bound, err := s.DeviceBound(ctx, p.Session); {
	case err != nil:
		return DeviceBinding{}, Token{}, err
	case bound:
		return DeviceBinding{}, Token{}, ErrDeviceProof
	}
	jwk, claims, err := verifyDeviceProof(proof, nil)
	if err != nil {
		return DeviceBinding{}, Token{}, ErrDeviceProof
	}
	if serr := s.spendDeviceChallenge(ctx, fs, challengeRegister+"\x00"+string(p.Session), claims.JTI); serr != nil {
		return DeviceBinding{}, Token{}, serr
	}
	var b [18]byte
	if _, err = io.ReadFull(s.rand, b[:]); err != nil {
		return DeviceBinding{}, Token{}, fmt.Errorf("auth: generating a binding: %w", err)
	}
	binding := DeviceBinding{ID: "dbs_" + base64.RawURLEncoding.EncodeToString(b[:]), Session: p.Session, User: p.User}
	data, err := json.Marshal(deviceBindingData{Session: p.Session, JWK: jwk})
	if err != nil {
		return DeviceBinding{}, Token{}, fmt.Errorf("auth: encoding a binding: %w", err)
	}
	records := []Ceremony{
		{ID: deviceKey("binding", binding.ID), Kind: ceremonyDeviceBinding, User: p.User, Binding: string(p.Session), Data: data, ExpiresAt: p.ExpiresAt},
		{ID: deviceKey("session", string(p.Session)), Kind: ceremonyDeviceSession, User: p.User, Binding: binding.ID, ExpiresAt: p.ExpiresAt},
	}
	for i := range records {
		if err = fs.PutCeremony(ctx, records[i]); err != nil {
			return DeviceBinding{}, Token{}, fmt.Errorf("auth: storing a binding: %w", err)
		}
	}
	tok, _, err := s.reissue(ctx, p.User, p.Session, EventDeviceBound)
	return binding, tok, err
}

// RefreshDevice checks proof, the refresh JWT signed by the key bound to
// binding and carrying a challenge from [Service.RefreshChallenge] for it,
// and reissues the bound session's token. It returns [ErrDeviceProof] for
// any failure, and [ErrUnauthenticated] when the session has ended.
func (s *Service) RefreshDevice(ctx context.Context, bindingID, proof string) (Token, Principal, error) {
	fs, ok := s.store.(FactorStore)
	if !ok {
		return Token{}, Principal{}, ErrDeviceProof
	}
	c, d, err := s.checkRefreshProof(ctx, fs, bindingID, proof)
	if err != nil {
		return Token{}, Principal{}, err
	}
	return s.reissue(ctx, c.User, d.Session, EventDeviceRefreshed)
}

// UnbindDevice ends a binding when DBSC is turned off. It checks proof
// like [Service.RefreshDevice], deletes the binding, and reissues the
// session's token, which from then on works for the session's whole
// lifetime. Without a valid proof nothing changes: the binding ID isn't a
// secret, and a stolen short-lived cookie must not become a long-lived
// one. It returns [ErrUnauthenticated] when the session has ended.
//
// The session can't be bound again: it keeps its record of the one
// binding offer it got.
func (s *Service) UnbindDevice(ctx context.Context, bindingID, proof string) (Token, Principal, error) {
	fs, ok := s.store.(FactorStore)
	if !ok {
		return Token{}, Principal{}, ErrDeviceProof
	}
	c, d, err := s.checkRefreshProof(ctx, fs, bindingID, proof)
	if err != nil {
		return Token{}, Principal{}, err
	}
	now := s.now()
	if _, err = fs.ConsumeCeremony(ctx, deviceKey("session", string(d.Session)), now, ceremonyDeviceSession); err != nil && !errors.Is(err, ErrNotFound) {
		return Token{}, Principal{}, fmt.Errorf("auth: deleting a binding: %w", err)
	}
	if _, err = fs.ConsumeCeremony(ctx, deviceKey("binding", bindingID), now, ceremonyDeviceBinding); err != nil && !errors.Is(err, ErrNotFound) {
		return Token{}, Principal{}, fmt.Errorf("auth: deleting a binding: %w", err)
	}
	return s.reissue(ctx, c.User, d.Session, EventDeviceUnbound)
}

// checkRefreshProof verifies a refresh proof for bindingID and spends its
// challenge.
func (s *Service) checkRefreshProof(ctx context.Context, fs FactorStore, bindingID, proof string) (Ceremony, deviceBindingData, error) {
	c, d, err := s.currentBinding(ctx, bindingID)
	if err != nil {
		return Ceremony{}, deviceBindingData{}, err
	}
	if _, claims, verr := verifyDeviceProof(proof, d.JWK); verr != nil {
		return Ceremony{}, deviceBindingData{}, ErrDeviceProof
	} else if serr := s.spendDeviceChallenge(ctx, fs, challengeRefresh+"\x00"+bindingID, claims.JTI); serr != nil {
		return Ceremony{}, deviceBindingData{}, serr
	}
	return c, d, nil
}

// currentBinding returns bindingID's record when it exists and is still
// its session's binding.
func (s *Service) currentBinding(ctx context.Context, bindingID string) (Ceremony, deviceBindingData, error) {
	fs, ok := s.store.(FactorStore)
	if !ok {
		return Ceremony{}, deviceBindingData{}, ErrDeviceProof
	}
	now := s.now()
	c, err := fs.CeremonyByID(ctx, deviceKey("binding", bindingID), now)
	if err != nil || c.Kind != ceremonyDeviceBinding {
		return Ceremony{}, deviceBindingData{}, ErrDeviceProof
	}
	var d deviceBindingData
	if err = json.Unmarshal(c.Data, &d); err != nil {
		return Ceremony{}, deviceBindingData{}, ErrDeviceProof
	}
	marker, err := fs.CeremonyByID(ctx, deviceKey("session", string(d.Session)), now)
	if err != nil || marker.Kind != ceremonyDeviceSession || marker.Binding != bindingID {
		return Ceremony{}, deviceBindingData{}, ErrDeviceProof
	}
	return c, d, nil
}

// DeviceBound reports whether session is bound to a browser key. On a
// store error it returns the error, and callers must not treat the
// session as unbound.
func (s *Service) DeviceBound(ctx context.Context, session SessionID) (bool, error) {
	fs, ok := s.store.(FactorStore)
	if !ok {
		return false, nil
	}
	_, err := fs.CeremonyByID(ctx, deviceKey("session", string(session)), s.now())
	switch {
	case errors.Is(err, ErrNotFound):
		return false, nil
	case err != nil:
		return false, fmt.Errorf("auth: reading a device binding: %w", err)
	}
	return true, nil
}

func (s *Service) spendDeviceChallenge(ctx context.Context, fs FactorStore, scope, challenge string) error {
	if challenge == "" {
		return ErrDeviceProof
	}
	_, err := fs.ConsumeCeremony(ctx, deviceKey("challenge", scope+"\x00"+challenge), s.now(), ceremonyDeviceChallenge)
	switch {
	case errors.Is(err, ErrNotFound):
		return ErrDeviceProof
	case err != nil:
		return fmt.Errorf("auth: reading a device challenge: %w", err)
	}
	return nil
}

// reissue gives a live human session of user a new token without the old
// one. Only a verified device proof may call it.
func (s *Service) reissue(ctx context.Context, user UserID, id SessionID, kind EventKind) (Token, Principal, error) {
	recs, err := s.store.ListSessions(ctx, user)
	if err != nil {
		return Token{}, Principal{}, storeErr("list sessions", err)
	}
	now := s.now()
	i := slices.IndexFunc(recs, func(r SessionRecord) bool { return r.ID == id })
	if i < 0 || recs[i].Kind != SessionHuman || !recs[i].RevokedAt.IsZero() || !now.Before(recs[i].ExpiresAt) {
		return Token{}, Principal{}, ErrUnauthenticated
	}
	rec := recs[i]
	secret, err := token.Generate(s.rand, s.brand, token.KindHumanSession)
	if err != nil {
		return Token{}, Principal{}, err
	}
	ev := Event{Client: ClientFrom(ctx), Actor: ActorFrom(ctx), Kind: kind, At: now, User: rec.User, Session: rec.ID}
	swap := Swap{Old: rec.CurrentHash, Next: token.Hash(secret), GraceUntil: now.Add(s.policy.RotateGrace), At: now}
	if err := s.store.SwapToken(ctx, rec.ID, swap, ev); err != nil {
		return Token{}, Principal{}, storeErr("swap token", err)
	}
	s.emit(ctx, ev)
	rec.RotatedAt = now
	return newToken(secret, s.prefixLen), principalOf(&rec), nil
}

// deviceClaims are the parts of a DBSC proof the server checks.
type deviceClaims struct {
	JTI string `json:"jti"`
}

// verifyDeviceProof checks a DBSC proof: a compact JWS with typ
// "dbsc+jwt" and alg ES256 or RS256. With bound nil it is a registration,
// whose key comes from the jwk header parameter; otherwise it must be
// signed by bound and carry no jwk. It returns the key as a JWK.
func verifyDeviceProof(proof string, bound json.RawMessage) (json.RawMessage, deviceClaims, error) {
	var claims deviceClaims
	if len(proof) > maxDeviceProof {
		return nil, claims, ErrDeviceProof
	}
	parts := strings.Split(proof, ".")
	if len(parts) != 3 {
		return nil, claims, ErrDeviceProof
	}
	var hdr struct {
		Typ string          `json:"typ"`
		Alg string          `json:"alg"`
		JWK json.RawMessage `json:"jwk"`
	}
	if err := decodeSegment(parts[0], &hdr); err != nil || hdr.Typ != "dbsc+jwt" {
		return nil, claims, ErrDeviceProof
	}
	jwk := bound
	switch {
	case bound == nil && len(hdr.JWK) == 0, bound != nil && len(hdr.JWK) > 0:
		return nil, claims, ErrDeviceProof
	case bound == nil:
		jwk = hdr.JWK
	}
	key, err := parseJWK(jwk, hdr.Alg)
	if err != nil {
		return nil, claims, ErrDeviceProof
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return nil, claims, ErrDeviceProof
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if !verifySignature(key, digest[:], sig) {
		return nil, claims, ErrDeviceProof
	}
	if err := decodeSegment(parts[1], &claims); err != nil {
		return nil, claims, ErrDeviceProof
	}
	return jwk, claims, nil
}

func decodeSegment(seg string, v any) error {
	b, err := base64.RawURLEncoding.DecodeString(seg)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}

type jwkFields struct {
	Kty string `json:"kty"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	Y   string `json:"y"`
	N   string `json:"n"`
	E   string `json:"e"`
}

// parseJWK reads an ES256 (P-256) or RS256 (at least 2048-bit) public key.
func parseJWK(raw json.RawMessage, alg string) (crypto.PublicKey, error) {
	var k jwkFields
	if err := json.Unmarshal(raw, &k); err != nil {
		return nil, err
	}
	switch {
	case alg == "ES256" && k.Kty == "EC" && k.Crv == "P-256":
		return parseEC(&k)
	case alg == "RS256" && k.Kty == "RSA":
		return parseRSA(&k)
	}
	return nil, errors.New("unsupported key")
}

// parseEC reads a P-256 point; it rejects points off the curve.
func parseEC(k *jwkFields) (crypto.PublicKey, error) {
	x, errX := base64.RawURLEncoding.DecodeString(k.X)
	y, errY := base64.RawURLEncoding.DecodeString(k.Y)
	if errX != nil || errY != nil || len(x) != 32 || len(y) != 32 {
		return nil, errors.New("bad EC coordinates")
	}
	return ecdsa.ParseUncompressedPublicKey(elliptic.P256(), slices.Concat([]byte{4}, x, y))
}

func parseRSA(k *jwkFields) (crypto.PublicKey, error) {
	n, errN := base64.RawURLEncoding.DecodeString(k.N)
	e, errE := base64.RawURLEncoding.DecodeString(k.E)
	if errN != nil || errE != nil || len(e) == 0 || len(e) > 4 {
		return nil, errors.New("bad RSA key")
	}
	exp := new(big.Int).SetBytes(e).Int64()
	pub := &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(exp)}
	if exp < 3 || pub.N.BitLen() < 2048 {
		return nil, errors.New("weak RSA key")
	}
	return pub, nil
}

func verifySignature(key crypto.PublicKey, digest, sig []byte) bool {
	switch k := key.(type) {
	case *ecdsa.PublicKey:
		if len(sig) != 64 {
			return false
		}
		r, s := new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])
		return ecdsa.Verify(k, digest, r, s)
	case *rsa.PublicKey:
		return rsa.VerifyPKCS1v15(k, crypto.SHA256, digest, sig) == nil
	}
	return false
}
