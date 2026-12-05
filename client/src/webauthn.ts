// WebAuthn plumbing: JSON options in, JSON credentials out, and capability
// detection. It prefers the browser's own JSON helpers and falls back to
// converting base64url fields by hand.

/** base64url without padding, as WebAuthn JSON uses. */
export function toBase64url(buf: ArrayBuffer | ArrayBufferView): string {
  const bytes = buf instanceof ArrayBuffer ? new Uint8Array(buf) : new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength)
  let bin = ''
  for (const b of bytes) bin += String.fromCharCode(b)
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
}

/** Decodes base64url, with or without padding. */
export function fromBase64url(s: string): ArrayBuffer {
  const b64 = s.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((s.length + 3) % 4)
  const bin = atob(b64)
  const out = new Uint8Array(bin.length)
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i)
  return out.buffer
}

type Json = Record<string, unknown>

interface PKC {
  parseCreationOptionsFromJSON?: (o: Json) => PublicKeyCredentialCreationOptions
  parseRequestOptionsFromJSON?: (o: Json) => PublicKeyCredentialRequestOptions
  getClientCapabilities?: () => Promise<Record<string, boolean>>
  signalUnknownCredential?: (o: Json) => Promise<void>
  signalAllAcceptedCredentials?: (o: Json) => Promise<void>
  signalCurrentUserDetails?: (o: Json) => Promise<void>
  isConditionalMediationAvailable?: () => Promise<boolean>
  isUserVerifyingPlatformAuthenticatorAvailable?: () => Promise<boolean>
}

/** The PublicKeyCredential global, or undefined outside a WebAuthn browser. */
export function pkc(): PKC | undefined {
  return (globalThis as unknown as { PublicKeyCredential?: PKC }).PublicKeyCredential
}

/** Unwraps the server's `{publicKey: …}` and decodes it for create(). */
export function creationOptions(server: Json): PublicKeyCredentialCreationOptions {
  const o = (server.publicKey ?? server) as Json
  const native = pkc()?.parseCreationOptionsFromJSON
  if (native) return native(o)
  const user = o.user as Json
  return {
    ...(o as object),
    challenge: fromBase64url(o.challenge as string),
    user: { ...(user as object), id: fromBase64url(user.id as string) },
    excludeCredentials: ((o.excludeCredentials as Json[]) ?? []).map(c => ({ ...(c as object), id: fromBase64url(c.id as string) })),
  } as unknown as PublicKeyCredentialCreationOptions
}

/** Unwraps the server's `{publicKey: …}` and decodes it for get(). */
export function requestOptions(server: Json): PublicKeyCredentialRequestOptions {
  const o = (server.publicKey ?? server) as Json
  const native = pkc()?.parseRequestOptionsFromJSON
  if (native) return native(o)
  return {
    ...(o as object),
    challenge: fromBase64url(o.challenge as string),
    allowCredentials: ((o.allowCredentials as Json[]) ?? []).map(c => ({ ...(c as object), id: fromBase64url(c.id as string) })),
  } as unknown as PublicKeyCredentialRequestOptions
}

/** Encodes a credential from create() or get() for the server. */
export function credentialJSON(cred: PublicKeyCredential): Json {
  const withJSON = cred as PublicKeyCredential & { toJSON?: () => Json }
  if (typeof withJSON.toJSON === 'function') return withJSON.toJSON()
  const r = cred.response as AuthenticatorResponse & Partial<AuthenticatorAttestationResponse & AuthenticatorAssertionResponse>
  const response: Json = { clientDataJSON: toBase64url(r.clientDataJSON) }
  if (r.attestationObject) {
    response.attestationObject = toBase64url(r.attestationObject)
    response.transports = r.getTransports?.() ?? []
  }
  if (r.authenticatorData) response.authenticatorData = toBase64url(r.authenticatorData)
  if (r.signature) response.signature = toBase64url(r.signature)
  if (r.userHandle) response.userHandle = toBase64url(r.userHandle)
  return {
    id: cred.id,
    rawId: toBase64url(cred.rawId),
    type: cred.type,
    authenticatorAttachment: cred.authenticatorAttachment ?? undefined,
    clientExtensionResults: cred.getClientExtensionResults(),
    response,
  }
}

/** What this browser can do with passkeys. */
export interface Capabilities {
  /** WebAuthn is available at all. */
  webauthn: boolean
  /** Passkeys can appear in autofill (conditional UI). */
  conditionalGet: boolean
  /** The device has a built-in authenticator, such as Touch ID or Windows Hello. */
  platformAuthenticator: boolean
  /** Sign-in with a phone over QR and Bluetooth (hybrid transport). */
  hybridTransport: boolean
  /** The PRF extension, for keys derived from a passkey. */
  prf: boolean
  /** The browser can answer at once when no passkey exists (immediate mediation). */
  immediateGet: boolean
  /** The Signal API, to keep password managers in sync. */
  signals: boolean
}

/**
 * Reports what the browser supports. It uses getClientCapabilities()
 * where the browser has it, and older checks elsewhere.
 */
export async function capabilities(): Promise<Capabilities> {
  const p = pkc()
  const none: Capabilities = {
    webauthn: false, conditionalGet: false, platformAuthenticator: false, hybridTransport: false,
    prf: false, immediateGet: false, signals: false,
  }
  if (!p) return none
  const caps = (await p.getClientCapabilities?.().catch(() => undefined)) ?? {}
  const conditional = caps.conditionalGet ?? (await p.isConditionalMediationAvailable?.().catch(() => false)) ?? false
  const platform = caps.userVerifyingPlatformAuthenticator ??
    (await p.isUserVerifyingPlatformAuthenticatorAvailable?.().catch(() => false)) ?? false
  return {
    webauthn: true,
    conditionalGet: Boolean(conditional),
    platformAuthenticator: Boolean(platform),
    hybridTransport: Boolean(caps.hybridTransport),
    prf: Boolean(caps['extension:prf']),
    immediateGet: Boolean(caps.immediateGet),
    signals: typeof p.signalAllAcceptedCredentials === 'function',
  }
}
