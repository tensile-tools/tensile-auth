// WebAuthn plumbing: JSON options in, JSON credentials out, and capability
// detection. It prefers the browser's own JSON helpers and falls back to
// converting base64url fields by hand.
/** base64url without padding, as WebAuthn JSON uses. */
export function toBase64url(buf) {
    const bytes = buf instanceof ArrayBuffer ? new Uint8Array(buf) : new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength);
    let bin = '';
    for (const b of bytes)
        bin += String.fromCharCode(b);
    return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
/** Decodes base64url, with or without padding. */
export function fromBase64url(s) {
    const b64 = s.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((s.length + 3) % 4);
    const bin = atob(b64);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++)
        out[i] = bin.charCodeAt(i);
    return out.buffer;
}
/** The PublicKeyCredential global, or undefined outside a WebAuthn browser. */
export function pkc() {
    return globalThis.PublicKeyCredential;
}
/** Unwraps the server's `{publicKey: …}` and decodes it for create(). */
export function creationOptions(server) {
    const o = (server.publicKey ?? server);
    const native = pkc()?.parseCreationOptionsFromJSON;
    if (native)
        return native(o);
    const user = o.user;
    return {
        ...o,
        challenge: fromBase64url(o.challenge),
        user: { ...user, id: fromBase64url(user.id) },
        excludeCredentials: (o.excludeCredentials ?? []).map(c => ({ ...c, id: fromBase64url(c.id) })),
    };
}
/** Unwraps the server's `{publicKey: …}` and decodes it for get(). */
export function requestOptions(server) {
    const o = (server.publicKey ?? server);
    const native = pkc()?.parseRequestOptionsFromJSON;
    if (native)
        return native(o);
    return {
        ...o,
        challenge: fromBase64url(o.challenge),
        allowCredentials: (o.allowCredentials ?? []).map(c => ({ ...c, id: fromBase64url(c.id) })),
    };
}
/** Encodes a credential from create() or get() for the server. */
export function credentialJSON(cred) {
    const withJSON = cred;
    if (typeof withJSON.toJSON === 'function')
        return withJSON.toJSON();
    const r = cred.response;
    const response = { clientDataJSON: toBase64url(r.clientDataJSON) };
    if (r.attestationObject) {
        response.attestationObject = toBase64url(r.attestationObject);
        response.transports = r.getTransports?.() ?? [];
    }
    if (r.authenticatorData)
        response.authenticatorData = toBase64url(r.authenticatorData);
    if (r.signature)
        response.signature = toBase64url(r.signature);
    if (r.userHandle)
        response.userHandle = toBase64url(r.userHandle);
    return {
        id: cred.id,
        rawId: toBase64url(cred.rawId),
        type: cred.type,
        authenticatorAttachment: cred.authenticatorAttachment ?? undefined,
        clientExtensionResults: cred.getClientExtensionResults(),
        response,
    };
}
/**
 * Reports what the browser supports. It uses getClientCapabilities()
 * where the browser has it, and older checks elsewhere.
 */
export async function capabilities() {
    const p = pkc();
    const none = {
        webauthn: false, conditionalGet: false, platformAuthenticator: false, hybridTransport: false,
        prf: false, immediateGet: false, signals: false,
    };
    if (!p)
        return none;
    const caps = (await p.getClientCapabilities?.().catch(() => undefined)) ?? {};
    const conditional = caps.conditionalGet ?? (await p.isConditionalMediationAvailable?.().catch(() => false)) ?? false;
    const platform = caps.userVerifyingPlatformAuthenticator ??
        (await p.isUserVerifyingPlatformAuthenticatorAvailable?.().catch(() => false)) ?? false;
    return {
        webauthn: true,
        conditionalGet: Boolean(conditional),
        platformAuthenticator: Boolean(platform),
        hybridTransport: Boolean(caps.hybridTransport),
        prf: Boolean(caps['extension:prf']),
        immediateGet: Boolean(caps.immediateGet),
        signals: typeof p.signalAllAcceptedCredentials === 'function',
    };
}
