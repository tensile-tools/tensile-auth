import { type Problem } from './problem.ts';
import { toBase64url, type Capabilities } from './webauthn.ts';
/** The server routes the client calls. Each begin route answers WebAuthn options; each finish route takes the credential JSON. */
export interface Endpoints {
    signInBegin: string;
    signInFinish: string;
    signUpBegin: string;
    signUpFinish: string;
    stepUpBegin: string;
    stepUpFinish: string;
    addPasskeyBegin: string;
    addPasskeyFinish: string;
    signOut: string;
    /** Answers `{userId, credentialIds, name?, displayName?}` for the signed-in account, for the Signal API. */
    credentials: string;
    /** Takes `{code}` to finish a sign-in that needs TOTP. */
    totpVerify: string;
    /** Takes `{code}` to sign in with a recovery code. */
    recoverySignIn: string;
    /** Takes `{email, password}`; answers 202 for every address. */
    passwordSignUp: string;
    /** Takes `{email, password}`; answers the session, or `{needs}`. */
    passwordSignIn: string;
    /** Takes `{code, password?}` from a confirmation link. */
    passwordConfirm: string;
    /** Takes `{email}`; answers 202 for every address. */
    passwordForgot: string;
    /** Takes `{code, password, keepTokens?}` from a reset link. */
    passwordReset: string;
    /** Takes `{password}` to step the session up. */
    passwordStepUp: string;
    /** Takes `{current, next, endOtherSessions?}`. */
    passwordChange: string;
    /** Takes `{email?, password}`. */
    passwordAdd: string;
    /** Takes `{endOtherSessions?}`. */
    passwordRemove: string;
    /** Takes `{email}`; answers 202. */
    emailChange: string;
    /** Sends a fresh confirmation link; answers 202. */
    emailResend: string;
    /** Answers `{address, verified, password, changed_at}`. */
    passwordStatus: string;
    /** Answers the signed-in session. */
    me: string;
    /** Answers `{uri}` to start TOTP enrolment. */
    totpEnroll: string;
    /** Takes `{code}` to turn TOTP on. */
    totpConfirm: string;
    /** Answers the person's own TOTP status. */
    totpStatus: string;
    /** Removes the person's TOTP factor. */
    totpRemove: string;
    /** Answers `{codes}`, a new set of recovery codes. */
    recoveryGenerate: string;
    /** Takes `{code}`, one code typed back. */
    recoveryConfirm: string;
    /** Answers `{items}`, the approvals that wait for the person. */
    approvals: string;
    /** One approval; `{id}` is replaced. Its begin, finish, and deny routes add `/begin`, `/finish`, and `/deny`. */
    approval: string;
    /** Answers `{current, items}`, the session tree. */
    sessions: string;
    /** Revokes one session; `{id}` is replaced. */
    revokeSession: string;
    /** Revokes every other device. */
    revokeOthers: string;
    /** Answers `{items, chain}`; takes `?before=<seq>`. */
    activity: string;
    /** Answers `{items}`, recovery sign-ins the person can undo. */
    recoverySignIns: string;
    /** Takes `{session}`. */
    recoveryUndo: string;
    /** Answers `{sessions}`, the session tree with each agent's sessions. Served by the tensile-auth server. */
    agentsTree: string;
    /** Takes `{name, scopes}` and creates an agent. Served by the tensile-auth server. */
    agents: string;
    /** One agent; `{id}` is replaced. Its delegate and revoke routes add `/delegate` and `/revoke`. */
    agent: string;
    /** Takes `{name, scopes, ttl_seconds}` and creates a personal access token. */
    tokens: string;
    /** Takes `{code}` and answers what claiming an agent would do. */
    claimPeek: string;
    /** Takes `{code, scopes, ttl_seconds, key_thumbprint}` and claims an agent. */
    claimClaim: string;
    /** One OAuth authorization request; `{id}` is replaced. Its approve and deny routes add `/approve` and `/deny`. */
    oauthRequest: string;
    /** One device request; `{id}` is replaced with the user code. Its approve and deny routes add `/approve` and `/deny`. */
    deviceRequest: string;
}
/** Default routes, under `base`. */
export declare const defaultEndpoints: Endpoints;
export interface ClientOptions {
    /** Prefix for every endpoint, for example `https://tensile.example`. Default: same origin. */
    base?: string;
    endpoints?: Partial<Endpoints>;
    /** The relying party ID, for the Signal API. Default: the page's host name. */
    rpId?: string;
    /** BroadcastChannel name for tab sync. Default `tensile-auth`. */
    channel?: string;
    fetch?: typeof globalThis.fetch;
}
/**
 * The result of a ceremony. Branch on `outcome`; every case is one a
 * person can act on.
 */
export type Outcome<T = unknown> = {
    outcome: 'ok';
    data: T;
}
/** No passkey for this site, or the person closed the prompt: browsers can't tell these apart. Offer the other ways in. */
 | {
    outcome: 'no_passkey_or_cancelled';
}
/** This authenticator already holds a passkey for the account. */
 | {
    outcome: 'already_registered';
}
/** The browser has no WebAuthn, or not the feature asked for. */
 | {
    outcome: 'unsupported';
}
/** The account needs another factor first, for example `['totp']`: ask for it, then call `verifyTOTP`. */
 | {
    outcome: 'needs_factor';
    needs: string[];
}
/** Too many attempts; wait `retryAfter` seconds. */
 | {
    outcome: 'throttled';
    retryAfter: number;
}
/** The server refused; show `problem.title` and `problem.fix`. */
 | {
    outcome: 'problem';
    problem: Problem;
};
/** The account's address and password, from `passwordStatus`. */
export interface PasswordStatus {
    address: string;
    verified: boolean;
    password: boolean;
    changed_at: string;
}
/** The person's authenticator app, from `totpStatus`. */
export interface TOTPStatus {
    /** True when the account has a factor, confirmed or not. */
    enrolled: boolean;
    /** True once the first code was accepted: the app is on. */
    confirmed: boolean;
    /** True after too many wrong codes; setting it up again clears it. */
    locked: boolean;
    /** When the app was set up. */
    since?: string;
}
/** Session events every tab hears. */
export type SessionEvent = {
    type: 'signed-in' | 'signed-out' | 'stepped-up' | 'session-lost';
};
/** An agent, as the account routes name it. */
export interface AgentRef {
    id: string;
    name: string;
    /** The type the agent reported, for example `claude-code`. Trust it only when `verified`. */
    type?: string;
    verified?: boolean;
}
/** An approval an agent asked the person for. */
export interface ApprovalView {
    id: string;
    state: 'pending' | 'approved' | 'denied';
    agent: AgentRef | null;
    action: {
        kind: string;
        resource?: string;
        params?: Record<string, string>;
        summary: string;
    };
    expiresAt: string;
}
/** An agent the person owns, as the tensile-auth server answers it. */
export interface AgentView {
    id: string;
    owner: string;
    name: string;
    scopes: string[];
    created_at: string;
}
/** A token delegated to an agent, or a personal access token. Show `token` once; the server never returns it again. */
export interface IssuedToken {
    token: string;
    session: string;
    agent?: string;
    name?: string;
    scopes: string[];
    expires_at: string;
}
/** A pending OAuth authorization request, for the consent page. */
export interface AuthorizationView {
    id: string;
    client: string;
    client_name: string;
    /** `configured`, `metadata_document`, or `registered`. */
    client_kind: string;
    /** The host of a client ID metadata document. Show it, since anyone can name a client. */
    client_host?: string;
    redirect_uri: string;
    redirect_host: string;
    resource?: string;
    resource_name?: string;
    /** Every scope the app asks for. Show `granted_scopes` and `withheld_scopes` instead. */
    scopes: string[];
    /** The scopes that approving grants: those the person's session holds, and the OpenID Connect scopes. */
    granted_scopes: string[];
    /** The scopes the app asks for that the person's session doesn't hold. Approving doesn't grant them; say so on the consent page. */
    withheld_scopes: string[];
    /** Warnings to show next to the approve button. */
    warnings: string[];
    /** The app asked for a fresh sign-in; approving fails with `login_required` until the person signs in again. */
    login_required: boolean;
    created_at: string;
    expires_at: string;
}
/** A pending device request, for the device page. */
export interface DeviceRequestView {
    client: string;
    client_name: string;
    scopes: string[];
    /** The address of the device that asked. Show it, so people notice a request they didn't start. */
    requester?: string;
    created_at: string;
    expires_at: string;
}
/** One live session in the person's tree. */
export interface SessionView {
    id: string;
    /** `device`, `agent`, `token`, `app`, or `other`. */
    kind: string;
    agent?: AgentRef;
    name?: string;
    client?: string;
    device?: string;
    userAgent?: string;
    createdAt: string;
    lastSeenAt: string;
    expiresAt: string;
    children: SessionView[];
}
/** One audit event of the person. */
export interface ActivityEvent {
    seq: number;
    kind: string;
    at: string;
    agent?: AgentRef;
    session?: string;
    byAgent?: boolean;
    methods?: string[];
    action?: string;
    reason?: string;
    count?: number;
    summary?: string;
    seal?: string;
}
/** A page of activity and the state of the audit chain. */
export interface Activity {
    items: ActivityEvent[];
    chain: {
        /** `verified`: a check passed within 3 minutes; `tampered`: a check found a changed event; `unknown`: no check has finished; `unavailable`: checks fail. */
        state: 'verified' | 'tampered' | 'unknown' | 'unavailable';
        verified: boolean;
        /** When the chain last verified, while that still counts. */
        verified_at?: string;
        /** When the last check finished, and whether it couldn't run. */
        checked_at?: string;
        last_check_failed: boolean;
        /** How many of the listed events are sealed into the chain. */
        sealed: number;
        total: number;
    };
}
/** A sign-in with a recovery code that the person can still undo. */
export interface RecoverySignInView {
    session: string;
    at: string;
    undoBy: string;
    device?: string;
    changes: string[];
}
export interface StepUpOptions {
    /** Step up for one purpose only, for example `{name: 'secrets.edit', resource: 'repo:acme/api:prod'}`. */
    for?: {
        name: string;
        resource?: string;
    };
}
export interface EnterOptions {
    /** The name typed so far, for a new account if no passkey exists. */
    name?: string;
    /** Aborts a background conditional request before a modal prompt. */
    signal?: AbortSignal;
}
export declare class AuthClient {
    readonly endpoints: Endpoints;
    private readonly base;
    private readonly rpId;
    private readonly doFetch;
    private readonly channel;
    private readonly listeners;
    private conditional;
    private fresh;
    constructor(opts?: ClientOptions);
    /** Runs `fn` on every session event in this tab and others. Returns an unsubscribe function. */
    onSessionChange(fn: (e: SessionEvent) => void): () => void;
    /** Stops listening to other tabs. */
    close(): void;
    /** Reports what this browser supports, to choose screens. */
    capabilities(): Promise<Capabilities>;
    /** Signs in with a passkey through the browser's account chooser. */
    signIn(): Promise<Outcome>;
    /** Creates an account with a passkey. */
    signUp(opts: {
        name: string;
        displayName?: string;
    }): Promise<Outcome>;
    /** Adds a passkey to the signed-in account. */
    addPasskey(opts?: {
        label?: string;
    }): Promise<Outcome>;
    /** Confirms it's you with a passkey, for the whole session or for one purpose. */
    stepUp(opts?: StepUpOptions): Promise<Outcome>;
    /** Finishes a sign-in that answered `needs_factor` with a TOTP code. */
    verifyTOTP(code: string): Promise<Outcome>;
    /** Signs in with a recovery code. It may answer `needs_factor` when the account has TOTP. */
    signInWithRecoveryCode(code: string): Promise<Outcome>;
    /**
     * Starts an email and password sign-up. It answers `ok` for every
     * address: the person learns what happened by email. A refusal names
     * the password rule, for example `password_too_short`.
     */
    signUpWithPassword(opts: {
        email: string;
        password: string;
    }): Promise<Outcome>;
    /**
     * Signs in with an email address and a password. It may answer
     * `needs_factor` when the account has TOTP. Every failure is the same
     * `factor_rejected` problem. Use `<input type="password">` and allow
     * paste, so password managers work.
     */
    signInWithPassword(opts: {
        email: string;
        password: string;
    }): Promise<Outcome>;
    /**
     * Redeems the code of a confirmation link. The code comes from `code`,
     * or from the page's URL fragment (`#code=…`), which browsers don't
     * send to servers or in Referer; it is removed from the address bar
     * before the request, so it is posted once. When the answer is the
     * `confirm_sign_in` problem, ask the person to sign in, or for their
     * password, and call it again with `password`.
     */
    confirmEmail(opts?: {
        code?: string;
        password?: string;
    }): Promise<Outcome>;
    /** Asks for a reset link. It answers `ok` for every address. */
    forgotPassword(email: string): Promise<Outcome>;
    /**
     * Sets a new password with the code of a reset link, from `code` or the
     * URL fragment as for `confirmEmail`. A reset ends every session, this
     * one too; `keepTokens` keeps personal access tokens and OAuth grants.
     */
    resetPassword(opts: {
        password: string;
        code?: string;
        keepTokens?: boolean;
    }): Promise<Outcome>;
    /** Confirms it's you with your password. The server refuses it on an account with a passkey or TOTP. */
    stepUpWithPassword(password: string): Promise<Outcome>;
    /** Changes the password, after checking the current one. */
    changePassword(opts: {
        current: string;
        next: string;
        endOtherSessions?: boolean;
    }): Promise<Outcome>;
    /** Adds a password; `email` is needed when the account has no confirmed address. */
    addPassword(opts: {
        password: string;
        email?: string;
    }): Promise<Outcome>;
    /** Removes the password, when the account has another way to sign in. */
    removePassword(opts?: {
        endOtherSessions?: boolean;
    }): Promise<Outcome>;
    /** Asks to change the email address; the new one must be confirmed. */
    changeEmail(email: string): Promise<Outcome>;
    /** Sends a fresh confirmation link to an unconfirmed address. */
    resendVerification(): Promise<Outcome>;
    /** Reads the account's address and whether it has a password. */
    passwordStatus(): Promise<Outcome<PasswordStatus>>;
    /** Reads the signed-in session. */
    me(): Promise<Outcome<{
        user: string;
        assurance: string;
        methods: string[];
        recoveryOnly: boolean;
    }>>;
    /** Lists the approvals that wait for the person, newest first. */
    approvals(): Promise<Outcome<ApprovalView[]>>;
    /** Reads one approval. */
    approval(id: string): Promise<Outcome<ApprovalView>>;
    /**
     * Approves an agent's request with a passkey. The passkey signs the
     * approval's challenge, which covers the exact action.
     */
    approve(id: string): Promise<Outcome>;
    /** Declines an agent's request. */
    deny(id: string): Promise<Outcome>;
    /** Reads the person's session tree and which session is this one. */
    sessions(): Promise<Outcome<{
        current: string;
        items: SessionView[];
    }>>;
    /** Revokes one of the person's sessions and everything delegated from it. */
    revokeSession(id: string): Promise<Outcome>;
    /** Signs out every other device. It steps up first when the server asks. */
    signOutOthers(): Promise<Outcome<{
        revoked: number;
    }>>;
    /** Reads the person's latest audit events and the chain state. */
    activity(opts?: {
        before?: number;
    }): Promise<Outcome<Activity>>;
    /** Lists recovery sign-ins the person can still undo. */
    recoverySignIns(): Promise<Outcome<RecoverySignInView[]>>;
    /** Undoes a recovery sign-in the person says wasn't them. */
    undoRecovery(session: string): Promise<Outcome<Record<string, number | boolean>>>;
    /** Reads the person's sessions as a tree, with each agent's sessions under the session that delegated them. */
    agentsTree(): Promise<Outcome<{
        sessions: unknown[];
    }>>;
    /** Creates an agent the person owns. */
    createAgent(opts: {
        name: string;
        scopes?: string[];
    }): Promise<Outcome<AgentView>>;
    /** Issues a token for one of the person's agents. It steps up first when the server asks. */
    delegate(agent: string, opts?: {
        name?: string;
        scopes?: string[];
        ttlSeconds?: number;
        keyThumbprint?: string;
    }): Promise<Outcome<IssuedToken>>;
    /** Revokes one of the person's agents and every session it holds. */
    revokeAgent(agent: string): Promise<Outcome>;
    /** Creates a personal access token. It steps up first when the server asks. */
    createToken(opts: {
        name: string;
        scopes?: string[];
        ttlSeconds?: number;
    }): Promise<Outcome<IssuedToken>>;
    /** Reads what claiming an agent with a claim code would do, and the words the agent shows, without claiming it. */
    peekClaim(code: string): Promise<Outcome<{
        agent: Record<string, unknown>;
        words: string;
    }>>;
    /** Claims an agent that signed up by itself. */
    claimAgent(code: string, opts?: {
        scopes?: string[];
        ttlSeconds?: number;
        keyThumbprint?: string;
    }): Promise<Outcome<AgentView>>;
    /** Reads a pending OAuth authorization request, for the consent page. */
    authorization(id: string): Promise<Outcome<AuthorizationView>>;
    /** Approves an OAuth authorization request and answers where to send the browser. It steps up first when the server asks. */
    approveAuthorization(id: string): Promise<Outcome<{
        redirect_to: string;
    }>>;
    /** Denies an OAuth authorization request and answers where to send the browser. */
    denyAuthorization(id: string): Promise<Outcome<{
        redirect_to: string;
    }>>;
    /** Reads the pending device request for the code the person typed. */
    deviceRequest(userCode: string): Promise<Outcome<DeviceRequestView>>;
    /** Approves the device request for a user code. It steps up first when the server asks. */
    approveDevice(userCode: string): Promise<Outcome>;
    /** Denies the device request for a user code. */
    denyDevice(userCode: string): Promise<Outcome>;
    /** Starts TOTP enrolment and answers the `otpauth://` URI. */
    enrollTOTP(): Promise<Outcome<{
        uri: string;
    }>>;
    /** Turns TOTP on with a code from the app. */
    confirmTOTP(code: string): Promise<Outcome>;
    /** Answers whether the person's authenticator app is on, locked, or not set up. */
    totpStatus(): Promise<Outcome<TOTPStatus>>;
    /** Removes the person's authenticator app. It steps up first when the server asks for a fresh sign-in. */
    removeTOTP(): Promise<Outcome<TOTPStatus>>;
    /** Makes a new set of recovery codes, which replaces the old set. */
    generateRecoveryCodes(): Promise<Outcome<{
        codes: string[];
    }>>;
    /** Checks one recovery code typed back, so the person proves they saved the set. */
    confirmRecoveryCodes(code: string): Promise<Outcome>;
    private path;
    /**
     * Calls an account route like `fetch` does, stepping up when the server
     * asks, and turns the answer into an outcome instead of throwing.
     */
    private call;
    /** Posts JSON and turns the answer into an outcome. */
    private post;
    private postCode;
    /** Turns a successful finish into ok, or needs_factor when the server asks for more. */
    private settled;
    /** Signs out of this session in every tab. */
    signOut(): Promise<void>;
    /**
     * One entry point for "Continue". It asks the browser to answer at once
     * when it supports immediate mediation, so a person without a passkey
     * goes straight to sign-up with no failed prompt; elsewhere it shows the
     * normal prompt. Returns `no_passkey_or_cancelled` when there's no
     * passkey, so the page can offer sign-up, a phone, or a recovery code.
     * It cancels any background autofill request first, which otherwise
     * makes the modal prompt fail without a word.
     */
    enter(opts?: EnterOptions): Promise<Outcome>;
    /**
     * Offers passkeys in the autofill of an input with
     * `autocomplete="username webauthn"`. It resolves when the person picks
     * one, and is cancelled by any other ceremony this client starts.
     */
    autofill(): Promise<Outcome>;
    /**
     * Until when the session passes step-up checks, from the server's
     * Tensile-Auth-Fresh-Until header on the last response, or undefined.
     * Show it as a timer, or prompt before a sensitive action.
     */
    get freshUntil(): Date | undefined;
    /**
     * `fetch` that answers refusals the way a person would: on a step-up
     * challenge it runs the step-up (for the challenge's purpose, if any)
     * and retries once. Any other failure throws a `ProblemError`. A 401
     * tells every tab the session is gone.
     */
    fetch(input: string, init?: RequestInit & {
        stepUpFirst?: boolean;
    }): Promise<Response>;
    /**
     * Tells password managers which of this account's passkeys still exist
     * and the account's current name, through the WebAuthn Signal API, so
     * they stop offering removed passkeys. Call it after sign-in, after
     * removing a passkey, and after a rename. It does nothing where the
     * browser lacks the API.
     */
    syncPasskeys(): Promise<void>;
    private readFresh;
    private cancelAutofill;
    private notify;
    private begin;
    private finish;
    private assert;
    private register;
}
/**
 * Derives a non-extractable AES-GCM key from a passkey's PRF output, for
 * secrets the server never sees. `purpose` separates keys for different
 * uses of the same passkey. It returns `unsupported` when the output is
 * missing, so the page can offer its fallback, such as a passphrase.
 */
export declare function deriveKey(prfOutput: ArrayBuffer | undefined, purpose: string): Promise<CryptoKey | 'unsupported'>;
/** Creates an auth client. */
export declare function createAuthClient(opts?: ClientOptions): AuthClient;
export { toBase64url };
