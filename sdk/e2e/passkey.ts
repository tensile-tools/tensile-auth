// A software passkey for the contract test: a P-256 key that answers
// WebAuthn creation and request options with "none" attestation, as a
// platform authenticator with user verification does. Never use it
// anywhere but a test.

import { createHash, generateKeyPairSync, randomBytes, sign } from 'node:crypto'

type Options = { publicKey: { challenge: string; user?: { id: string } } }

const b64url = (b: Uint8Array) => Buffer.from(b).toString('base64url')
const sha256 = (b: Uint8Array | string) => createHash('sha256').update(b).digest()

// cbor encodes the few CBOR types an attestation needs: integers, byte
// strings, text strings, and maps.
function cbor(v: number | string | Uint8Array | Map<number | string, unknown>): Buffer {
  const head = (major: number, n: number) => {
    if (n < 24) return Buffer.from([(major << 5) | n])
    if (n < 0x100) return Buffer.from([(major << 5) | 24, n])
    if (n < 0x10000) return Buffer.from([(major << 5) | 25, n >> 8, n & 0xff])
    throw new RangeError('cbor: value too large for this encoder')
  }
  if (typeof v === 'number') return v >= 0 ? head(0, v) : head(1, -1 - v)
  if (typeof v === 'string') return Buffer.concat([head(3, Buffer.byteLength(v)), Buffer.from(v)])
  if (v instanceof Uint8Array) return Buffer.concat([head(2, v.byteLength), v])
  const parts = [head(5, v.size)]
  for (const [k, x] of v) parts.push(cbor(k), cbor(x as never))
  return Buffer.concat(parts)
}

export class Passkey {
  readonly #key = generateKeyPairSync('ec', { namedCurve: 'P-256' })
  readonly #id = randomBytes(16)
  #userHandle?: string

  readonly origin: string
  readonly rpId: string

  constructor(origin: string, rpId: string) {
    this.origin = origin
    this.rpId = rpId
  }

  /** Answers creation options, as navigator.credentials.create does. */
  create(options: Options): Record<string, unknown> {
    const o = options.publicKey
    this.#userHandle = o.user?.id
    const clientData = Buffer.from(JSON.stringify({ type: 'webauthn.create', challenge: o.challenge, origin: this.origin, crossOrigin: false }))
    const jwk = this.#key.publicKey.export({ format: 'jwk' })
    const cose = cbor(new Map<number, unknown>([[1, 2], [3, -7], [-1, 1], [-2, Buffer.from(jwk.x!, 'base64url')], [-3, Buffer.from(jwk.y!, 'base64url')]]))
    const idLen = Buffer.from([this.#id.byteLength >> 8, this.#id.byteLength & 0xff])
    // Flags: user present (0x01), user verified (0x04), attested credential data (0x40).
    const authData = Buffer.concat([sha256(this.rpId), Buffer.from([0x45]), Buffer.alloc(4), Buffer.alloc(16), idLen, this.#id, cose])
    const attestation = cbor(new Map<string, unknown>([['fmt', 'none'], ['attStmt', new Map()], ['authData', authData]]))
    return {
      id: b64url(this.#id), rawId: b64url(this.#id), type: 'public-key', authenticatorAttachment: 'platform',
      response: { clientDataJSON: b64url(clientData), attestationObject: b64url(attestation), transports: ['internal'] },
      clientExtensionResults: { credProps: { rk: true } },
    }
  }

  /** Answers request options, as navigator.credentials.get does. */
  get(options: Options): Record<string, unknown> {
    const clientData = Buffer.from(JSON.stringify({ type: 'webauthn.get', challenge: options.publicKey.challenge, origin: this.origin, crossOrigin: false }))
    const authData = Buffer.concat([sha256(this.rpId), Buffer.from([0x05]), Buffer.alloc(4)])
    const signature = sign('sha256', Buffer.concat([authData, sha256(clientData)]), this.#key.privateKey)
    return {
      id: b64url(this.#id), rawId: b64url(this.#id), type: 'public-key', authenticatorAttachment: 'platform',
      response: { clientDataJSON: b64url(clientData), authenticatorData: b64url(authData), signature: b64url(signature), userHandle: this.#userHandle },
      clientExtensionResults: {},
    }
  }
}
