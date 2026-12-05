/** base64url without padding, as WebAuthn JSON uses. */
export declare function toBase64url(buf: ArrayBuffer | ArrayBufferView): string;
/** Decodes base64url, with or without padding. */
export declare function fromBase64url(s: string): ArrayBuffer;
type Json = Record<string, unknown>;
interface PKC {
    parseCreationOptionsFromJSON?: (o: Json) => PublicKeyCredentialCreationOptions;
    parseRequestOptionsFromJSON?: (o: Json) => PublicKeyCredentialRequestOptions;
    getClientCapabilities?: () => Promise<Record<string, boolean>>;
    signalUnknownCredential?: (o: Json) => Promise<void>;
    signalAllAcceptedCredentials?: (o: Json) => Promise<void>;
    signalCurrentUserDetails?: (o: Json) => Promise<void>;
    isConditionalMediationAvailable?: () => Promise<boolean>;
    isUserVerifyingPlatformAuthenticatorAvailable?: () => Promise<boolean>;
}
/** The PublicKeyCredential global, or undefined outside a WebAuthn browser. */
export declare function pkc(): PKC | undefined;
/** Unwraps the server's `{publicKey: …}` and decodes it for create(). */
export declare function creationOptions(server: Json): PublicKeyCredentialCreationOptions;
/** Unwraps the server's `{publicKey: …}` and decodes it for get(). */
export declare function requestOptions(server: Json): PublicKeyCredentialRequestOptions;
/** Encodes a credential from create() or get() for the server. */
export declare function credentialJSON(cred: PublicKeyCredential): Json;
/** What this browser can do with passkeys. */
export interface Capabilities {
    /** WebAuthn is available at all. */
    webauthn: boolean;
    /** Passkeys can appear in autofill (conditional UI). */
    conditionalGet: boolean;
    /** The device has a built-in authenticator, such as Touch ID or Windows Hello. */
    platformAuthenticator: boolean;
    /** Sign-in with a phone over QR and Bluetooth (hybrid transport). */
    hybridTransport: boolean;
    /** The PRF extension, for keys derived from a passkey. */
    prf: boolean;
    /** The browser can answer at once when no passkey exists (immediate mediation). */
    immediateGet: boolean;
    /** The Signal API, to keep password managers in sync. */
    signals: boolean;
}
/**
 * Reports what the browser supports. It uses getClientCapabilities()
 * where the browser has it, and older checks elsewhere.
 */
export declare function capabilities(): Promise<Capabilities>;
export {};
