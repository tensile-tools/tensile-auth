// The auth client: ceremonies with honest outcomes, one entry point,
// step-up before the error, approvals, password-manager sync, PRF keys,
// and tab sync.
import { ProblemError, readProblem, stepUpCodes } from "./problem.js";
import { capabilities, credentialJSON, creationOptions, pkc, requestOptions, toBase64url } from "./webauthn.js";
/** Default routes, under `base`. */
export const defaultEndpoints = {
    signInBegin: '/auth/passkey/sign-in/begin',
    signInFinish: '/auth/passkey/sign-in/finish',
    signUpBegin: '/auth/passkey/sign-up/begin',
    signUpFinish: '/auth/passkey/sign-up/finish',
    stepUpBegin: '/auth/passkey/step-up/begin',
    stepUpFinish: '/auth/passkey/step-up/finish',
    addPasskeyBegin: '/auth/passkey/add/begin',
    addPasskeyFinish: '/auth/passkey/add/finish',
    signOut: '/auth/sign-out',
    credentials: '/auth/passkey/credentials',
    totpVerify: '/auth/totp/verify',
    recoverySignIn: '/auth/recovery/sign-in',
    passwordSignUp: '/auth/password/sign-up',
    passwordSignIn: '/auth/password/sign-in',
    passwordConfirm: '/auth/password/confirm',
    passwordForgot: '/auth/password/forgot',
    passwordReset: '/auth/password/reset',
    passwordStepUp: '/auth/password/step-up',
    passwordChange: '/auth/password/change',
    passwordAdd: '/auth/password/add',
    passwordRemove: '/auth/password/remove',
    emailChange: '/auth/email/change',
    emailResend: '/auth/email/resend',
    passwordStatus: '/auth/password/status',
    me: '/auth/me',
    totpEnroll: '/auth/totp/enroll',
    totpConfirm: '/auth/totp/confirm',
    totpStatus: '/auth/totp/status',
    totpRemove: '/auth/totp/remove',
    recoveryGenerate: '/auth/recovery/generate',
    recoveryConfirm: '/auth/recovery/confirm',
    approvals: '/auth/approvals',
    approval: '/auth/approvals/{id}',
    sessions: '/auth/sessions',
    revokeSession: '/auth/sessions/{id}/revoke',
    revokeOthers: '/auth/sessions/revoke-others',
    activity: '/auth/activity',
    recoverySignIns: '/auth/recovery/sign-ins',
    recoveryUndo: '/auth/recovery/undo',
    agentsTree: '/auth/agents/tree',
    agents: '/auth/agents',
    agent: '/auth/agents/{id}',
    tokens: '/auth/tokens',
    claimPeek: '/auth/claims/peek',
    claimClaim: '/auth/claims/claim',
    oauthRequest: '/auth/oauth/requests/{id}',
    deviceRequest: '/auth/device/{id}',
};
/** Sentinel for "the browser answered that no passkey exists". */
const noPasskey = Symbol('no passkey');
export class AuthClient {
    endpoints;
    base;
    rpId;
    doFetch;
    channel;
    listeners = new Set();
    conditional;
    fresh;
    constructor(opts = {}) {
        this.base = opts.base ?? '';
        this.endpoints = { ...defaultEndpoints, ...opts.endpoints };
        this.rpId = opts.rpId ?? globalThis.location?.hostname;
        this.doFetch = opts.fetch ?? globalThis.fetch.bind(globalThis);
        if (typeof BroadcastChannel !== 'undefined') {
            this.channel = new BroadcastChannel(opts.channel ?? 'tensile-auth');
            this.channel.onmessage = (m) => this.notify(m.data, false);
        }
    }
    /** Runs `fn` on every session event in this tab and others. Returns an unsubscribe function. */
    onSessionChange(fn) {
        this.listeners.add(fn);
        return () => this.listeners.delete(fn);
    }
    /** Stops listening to other tabs. */
    close() {
        this.channel?.close();
    }
    /** Reports what this browser supports, to choose screens. */
    capabilities() {
        return capabilities();
    }
    /** Signs in with a passkey through the browser's account chooser. */
    signIn() {
        return this.assert(this.endpoints.signInBegin, this.endpoints.signInFinish, {}, 'signed-in');
    }
    /** Creates an account with a passkey. */
    signUp(opts) {
        return this.register(this.endpoints.signUpBegin, this.endpoints.signUpFinish, opts, 'signed-in');
    }
    /** Adds a passkey to the signed-in account. */
    addPasskey(opts = {}) {
        return this.register(this.endpoints.addPasskeyBegin, this.endpoints.addPasskeyFinish, opts, undefined);
    }
    /** Confirms it's you with a passkey, for the whole session or for one purpose. */
    stepUp(opts = {}) {
        return this.assert(this.endpoints.stepUpBegin, this.endpoints.stepUpFinish, opts.for ? { for: opts.for } : {}, 'stepped-up');
    }
    /** Finishes a sign-in that answered `needs_factor` with a TOTP code. */
    verifyTOTP(code) {
        return this.postCode(this.endpoints.totpVerify, code);
    }
    /** Signs in with a recovery code. It may answer `needs_factor` when the account has TOTP. */
    signInWithRecoveryCode(code) {
        return this.postCode(this.endpoints.recoverySignIn, code);
    }
    /**
     * Starts an email and password sign-up. It answers `ok` for every
     * address: the person learns what happened by email. A refusal names
     * the password rule, for example `password_too_short`.
     */
    signUpWithPassword(opts) {
        return this.post(this.endpoints.passwordSignUp, opts);
    }
    /**
     * Signs in with an email address and a password. It may answer
     * `needs_factor` when the account has TOTP. Every failure is the same
     * `factor_rejected` problem. Use `<input type="password">` and allow
     * paste, so password managers work.
     */
    async signInWithPassword(opts) {
        this.cancelAutofill();
        const r = await this.post(this.endpoints.passwordSignIn, opts);
        return r.outcome === 'ok' ? this.settled(r.data) : r;
    }
    /**
     * Redeems the code of a confirmation link. The code comes from `code`,
     * or from the page's URL fragment (`#code=…`), which browsers don't
     * send to servers or in Referer; it is removed from the address bar
     * before the request, so it is posted once. When the answer is the
     * `confirm_sign_in` problem, ask the person to sign in, or for their
     * password, and call it again with `password`.
     */
    confirmEmail(opts = {}) {
        const code = opts.code ?? takeCodeFromFragment();
        if (!code)
            return Promise.resolve(problemOutcome(missingCode));
        return this.post(this.endpoints.passwordConfirm, { code, password: opts.password });
    }
    /** Asks for a reset link. It answers `ok` for every address. */
    forgotPassword(email) {
        return this.post(this.endpoints.passwordForgot, { email });
    }
    /**
     * Sets a new password with the code of a reset link, from `code` or the
     * URL fragment as for `confirmEmail`. A reset ends every session, this
     * one too; `keepTokens` keeps personal access tokens and OAuth grants.
     */
    async resetPassword(opts) {
        const code = opts.code ?? takeCodeFromFragment();
        if (!code)
            return problemOutcome(missingCode);
        const r = await this.post(this.endpoints.passwordReset, { code, password: opts.password, keepTokens: opts.keepTokens ?? false });
        if (r.outcome === 'ok')
            this.notify({ type: 'signed-out' }, true);
        return r;
    }
    /** Confirms it's you with your password. The server refuses it on an account with a passkey or TOTP. */
    stepUpWithPassword(password) {
        return this.post(this.endpoints.passwordStepUp, { password }, 'stepped-up');
    }
    /** Changes the password, after checking the current one. */
    changePassword(opts) {
        return this.post(this.endpoints.passwordChange, opts);
    }
    /** Adds a password; `email` is needed when the account has no confirmed address. */
    addPassword(opts) {
        return this.post(this.endpoints.passwordAdd, opts);
    }
    /** Removes the password, when the account has another way to sign in. */
    removePassword(opts = {}) {
        return this.post(this.endpoints.passwordRemove, opts);
    }
    /** Asks to change the email address; the new one must be confirmed. */
    changeEmail(email) {
        return this.post(this.endpoints.emailChange, { email });
    }
    /** Sends a fresh confirmation link to an unconfirmed address. */
    resendVerification() {
        return this.post(this.endpoints.emailResend, {});
    }
    /** Reads the account's address and whether it has a password. */
    async passwordStatus() {
        const res = await this.doFetch(this.base + this.endpoints.passwordStatus, { credentials: 'same-origin' });
        if (!res.ok)
            return problemOutcome(await readProblem(res));
        return { outcome: 'ok', data: await res.json() };
    }
    /** Reads the signed-in session. */
    me() {
        return this.call('GET', this.endpoints.me);
    }
    /** Lists the approvals that wait for the person, newest first. */
    async approvals() {
        const r = await this.call('GET', this.endpoints.approvals);
        return r.outcome === 'ok' ? { outcome: 'ok', data: r.data.items } : r;
    }
    /** Reads one approval. */
    approval(id) {
        return this.call('GET', this.path('approval', id));
    }
    /**
     * Approves an agent's request with a passkey. The passkey signs the
     * approval's challenge, which covers the exact action.
     */
    approve(id) {
        const base = this.path('approval', id);
        return this.assert(base + '/begin', base + '/finish', {}, undefined);
    }
    /** Declines an agent's request. */
    deny(id) {
        return this.call('POST', this.path('approval', id) + '/deny');
    }
    /** Reads the person's session tree and which session is this one. */
    sessions() {
        return this.call('GET', this.endpoints.sessions);
    }
    /** Revokes one of the person's sessions and everything delegated from it. */
    revokeSession(id) {
        return this.call('POST', this.path('revokeSession', id));
    }
    /** Signs out every other device. It steps up first when the server asks. */
    signOutOthers() {
        return this.call('POST', this.endpoints.revokeOthers);
    }
    /** Reads the person's latest audit events and the chain state. */
    activity(opts = {}) {
        return this.call('GET', this.endpoints.activity + (opts.before ? `?before=${encodeURIComponent(opts.before)}` : ''));
    }
    /** Lists recovery sign-ins the person can still undo. */
    async recoverySignIns() {
        const r = await this.call('GET', this.endpoints.recoverySignIns);
        return r.outcome === 'ok' ? { outcome: 'ok', data: r.data.items } : r;
    }
    /** Undoes a recovery sign-in the person says wasn't them. */
    undoRecovery(session) {
        return this.call('POST', this.endpoints.recoveryUndo, { session });
    }
    /** Reads the person's sessions as a tree, with each agent's sessions under the session that delegated them. */
    agentsTree() {
        return this.call('GET', this.endpoints.agentsTree);
    }
    /** Creates an agent the person owns. */
    createAgent(opts) {
        return this.call('POST', this.endpoints.agents, { name: opts.name, scopes: opts.scopes ?? [] });
    }
    /** Issues a token for one of the person's agents. It steps up first when the server asks. */
    delegate(agent, opts = {}) {
        return this.call('POST', this.path('agent', agent) + '/delegate', {
            name: opts.name ?? '', scopes: opts.scopes ?? [], ttl_seconds: opts.ttlSeconds ?? 0, key_thumbprint: opts.keyThumbprint ?? '',
        });
    }
    /** Revokes one of the person's agents and every session it holds. */
    revokeAgent(agent) {
        return this.call('POST', this.path('agent', agent) + '/revoke');
    }
    /** Creates a personal access token. It steps up first when the server asks. */
    createToken(opts) {
        return this.call('POST', this.endpoints.tokens, { name: opts.name, scopes: opts.scopes ?? [], ttl_seconds: opts.ttlSeconds ?? 0 });
    }
    /** Reads what claiming an agent with a claim code would do, and the words the agent shows, without claiming it. */
    peekClaim(code) {
        return this.call('POST', this.endpoints.claimPeek, { code });
    }
    /** Claims an agent that signed up by itself. */
    claimAgent(code, opts = {}) {
        return this.call('POST', this.endpoints.claimClaim, {
            code, scopes: opts.scopes ?? [], ttl_seconds: opts.ttlSeconds ?? 0, key_thumbprint: opts.keyThumbprint ?? '',
        });
    }
    /** Reads a pending OAuth authorization request, for the consent page. */
    authorization(id) {
        return this.call('GET', this.path('oauthRequest', id));
    }
    /** Approves an OAuth authorization request and answers where to send the browser. It steps up first when the server asks. */
    approveAuthorization(id) {
        return this.call('POST', this.path('oauthRequest', id) + '/approve');
    }
    /** Denies an OAuth authorization request and answers where to send the browser. */
    denyAuthorization(id) {
        return this.call('POST', this.path('oauthRequest', id) + '/deny');
    }
    /** Reads the pending device request for the code the person typed. */
    deviceRequest(userCode) {
        return this.call('GET', this.path('deviceRequest', userCode));
    }
    /** Approves the device request for a user code. It steps up first when the server asks. */
    approveDevice(userCode) {
        return this.call('POST', this.path('deviceRequest', userCode) + '/approve');
    }
    /** Denies the device request for a user code. */
    denyDevice(userCode) {
        return this.call('POST', this.path('deviceRequest', userCode) + '/deny');
    }
    /** Starts TOTP enrolment and answers the `otpauth://` URI. */
    enrollTOTP() {
        return this.call('POST', this.endpoints.totpEnroll);
    }
    /** Turns TOTP on with a code from the app. */
    confirmTOTP(code) {
        return this.call('POST', this.endpoints.totpConfirm, { code });
    }
    /** Answers whether the person's authenticator app is on, locked, or not set up. */
    totpStatus() {
        return this.call('GET', this.endpoints.totpStatus);
    }
    /** Removes the person's authenticator app. It steps up first when the server asks for a fresh sign-in. */
    removeTOTP() {
        return this.call('POST', this.endpoints.totpRemove);
    }
    /** Makes a new set of recovery codes, which replaces the old set. */
    generateRecoveryCodes() {
        return this.call('POST', this.endpoints.recoveryGenerate);
    }
    /** Checks one recovery code typed back, so the person proves they saved the set. */
    confirmRecoveryCodes(code) {
        return this.call('POST', this.endpoints.recoveryConfirm, { code });
    }
    path(name, id) {
        return this.endpoints[name].replace('{id}', encodeURIComponent(id));
    }
    /**
     * Calls an account route like `fetch` does, stepping up when the server
     * asks, and turns the answer into an outcome instead of throwing.
     */
    async call(method, path, body) {
        const init = { method };
        if (body !== undefined) {
            init.headers = { 'content-type': 'application/json' };
            init.body = JSON.stringify(body);
        }
        try {
            const res = await this.fetch(path, init);
            const data = res.headers.get('content-type')?.includes('json') ? await res.json() : undefined;
            return { outcome: 'ok', data: data };
        }
        catch (e) {
            if (e instanceof ProblemError)
                return problemOutcome(e.problem);
            throw e;
        }
    }
    /** Posts JSON and turns the answer into an outcome. */
    async post(path, body, event) {
        const res = await this.doFetch(this.base + path, {
            method: 'POST', credentials: 'same-origin',
            headers: { 'content-type': 'application/json' }, body: JSON.stringify(body),
        });
        this.readFresh(res);
        if (!res.ok)
            return problemOutcome(await readProblem(res));
        const data = res.headers.get('content-type')?.includes('json') ? await res.json() : undefined;
        if (event)
            this.notify({ type: event }, true);
        return { outcome: 'ok', data };
    }
    async postCode(path, code) {
        const res = await this.doFetch(this.base + path, {
            method: 'POST', credentials: 'same-origin',
            headers: { 'content-type': 'application/json' }, body: JSON.stringify({ code }),
        });
        if (!res.ok)
            return problemOutcome(await readProblem(res));
        return this.settled(await res.json());
    }
    /** Turns a successful finish into ok, or needs_factor when the server asks for more. */
    settled(data) {
        const needs = data?.needs;
        if (Array.isArray(needs) && needs.length > 0)
            return { outcome: 'needs_factor', needs };
        this.notify({ type: 'signed-in' }, true);
        return { outcome: 'ok', data };
    }
    /** Signs out of this session in every tab. */
    async signOut() {
        await this.doFetch(this.base + this.endpoints.signOut, { method: 'POST', credentials: 'same-origin' });
        this.notify({ type: 'signed-out' }, true);
    }
    /**
     * One entry point for "Continue". It asks the browser to answer at once
     * when it supports immediate mediation, so a person without a passkey
     * goes straight to sign-up with no failed prompt; elsewhere it shows the
     * normal prompt. Returns `no_passkey_or_cancelled` when there's no
     * passkey, so the page can offer sign-up, a phone, or a recovery code.
     * It cancels any background autofill request first, which otherwise
     * makes the modal prompt fail without a word.
     */
    async enter(opts = {}) {
        this.cancelAutofill();
        const caps = await capabilities();
        if (!caps.webauthn)
            return { outcome: 'unsupported' };
        return this.assert(this.endpoints.signInBegin, this.endpoints.signInFinish, {}, 'signed-in', caps.immediateGet ? 'immediate' : undefined, opts.signal);
    }
    /**
     * Offers passkeys in the autofill of an input with
     * `autocomplete="username webauthn"`. It resolves when the person picks
     * one, and is cancelled by any other ceremony this client starts.
     */
    async autofill() {
        const caps = await capabilities();
        if (!caps.conditionalGet)
            return { outcome: 'unsupported' };
        this.cancelAutofill();
        this.conditional = new AbortController();
        return this.assert(this.endpoints.signInBegin, this.endpoints.signInFinish, {}, 'signed-in', 'conditional', this.conditional.signal);
    }
    /**
     * Until when the session passes step-up checks, from the server's
     * Tensile-Auth-Fresh-Until header on the last response, or undefined.
     * Show it as a timer, or prompt before a sensitive action.
     */
    get freshUntil() {
        return this.fresh;
    }
    /**
     * `fetch` that answers refusals the way a person would: on a step-up
     * challenge it runs the step-up (for the challenge's purpose, if any)
     * and retries once. Any other failure throws a `ProblemError`. A 401
     * tells every tab the session is gone.
     */
    async fetch(input, init = {}) {
        const { stepUpFirst, ...rest } = init;
        init = rest;
        if (stepUpFirst && !(this.fresh && this.fresh.getTime() > Date.now())) {
            const step = await this.stepUp();
            if (step.outcome !== 'ok')
                throw new ProblemError(step.outcome === 'problem' ? step.problem : cancelled);
        }
        const res = await this.doFetch(this.base + input, { credentials: 'same-origin', ...init });
        this.readFresh(res);
        if (res.ok)
            return res;
        const problem = await readProblem(res);
        if (res.status === 401 && problem.code === 'unauthenticated')
            this.notify({ type: 'session-lost' }, true);
        if (stepUpCodes.has(problem.code) && problem.challenge?.satisfy_with.includes('passkey')) {
            const step = await this.stepUp({ for: problem.challenge.purpose });
            if (step.outcome === 'ok') {
                const again = await this.doFetch(this.base + input, { credentials: 'same-origin', ...init });
                if (again.ok)
                    return again;
                throw new ProblemError(await readProblem(again));
            }
        }
        throw new ProblemError(problem);
    }
    /**
     * Tells password managers which of this account's passkeys still exist
     * and the account's current name, through the WebAuthn Signal API, so
     * they stop offering removed passkeys. Call it after sign-in, after
     * removing a passkey, and after a rename. It does nothing where the
     * browser lacks the API.
     */
    async syncPasskeys() {
        const p = pkc();
        if (!p?.signalAllAcceptedCredentials || !this.rpId)
            return;
        const res = await this.doFetch(this.base + this.endpoints.credentials, { credentials: 'same-origin' });
        if (!res.ok)
            return;
        const info = (await res.json());
        await p.signalAllAcceptedCredentials({ rpId: this.rpId, userId: info.userId, allAcceptedCredentialIds: info.credentialIds });
        if (info.name && p.signalCurrentUserDetails) {
            await p.signalCurrentUserDetails({ rpId: this.rpId, userId: info.userId, name: info.name, displayName: info.displayName ?? info.name });
        }
    }
    readFresh(res) {
        const until = res.headers.get('tensile-auth-fresh-until');
        if (until)
            this.fresh = new Date(until);
        else if (res.headers.has('tensile-auth-assurance'))
            this.fresh = undefined;
    }
    cancelAutofill() {
        this.conditional?.abort();
        this.conditional = undefined;
    }
    notify(e, broadcast) {
        for (const fn of this.listeners)
            fn(e);
        if (broadcast)
            this.channel?.postMessage(e);
    }
    async begin(path, body) {
        const res = await this.doFetch(this.base + path, {
            method: 'POST', credentials: 'same-origin',
            headers: { 'content-type': 'application/json' }, body: JSON.stringify(body),
        });
        if (!res.ok)
            return problemOutcome(await readProblem(res));
        return (await res.json());
    }
    async finish(path, cred, event) {
        const res = await this.doFetch(this.base + path, {
            method: 'POST', credentials: 'same-origin',
            headers: { 'content-type': 'application/json' }, body: JSON.stringify(credentialJSON(cred)),
        });
        if (!res.ok) {
            // A rejection is generic on purpose: it can mean an expired ceremony
            // or a failed check as well as a removed passkey. Signalling the
            // passkey as unknown here could make a password manager delete one
            // that still works, so only syncPasskeys tells it what exists.
            return problemOutcome(await readProblem(res));
        }
        const data = res.headers.get('content-type')?.includes('json') ? await res.json() : undefined;
        if (event === 'signed-in')
            return this.settled(data);
        if (event)
            this.notify({ type: event }, true);
        return { outcome: 'ok', data };
    }
    async assert(beginPath, finishPath, body, event, mediation, signal) {
        if (!pkc() || !globalThis.navigator?.credentials)
            return { outcome: 'unsupported' };
        if (mediation !== 'conditional')
            this.cancelAutofill();
        const opts = await this.begin(beginPath, body);
        if ('outcome' in opts)
            return opts;
        let cred;
        try {
            // "immediate" is newer than the DOM types: the browser answers at once
            // when no passkey exists instead of showing a prompt.
            const req = { publicKey: requestOptions(opts), signal, mediation };
            cred = await navigator.credentials.get(req);
        }
        catch (e) {
            // Some browsers report immediate mediation in getClientCapabilities
            // but reject the value itself: fall back to the normal prompt.
            if (mediation === 'immediate' && e instanceof TypeError) {
                return this.assert(beginPath, finishPath, body, event, undefined, signal);
            }
            const r = ceremonyError(e);
            if (r === noPasskey)
                return { outcome: 'no_passkey_or_cancelled' };
            return r;
        }
        if (cred === null)
            return { outcome: 'no_passkey_or_cancelled' };
        return this.finish(finishPath, cred, event);
    }
    async register(beginPath, finishPath, body, event) {
        if (!pkc() || !globalThis.navigator?.credentials)
            return { outcome: 'unsupported' };
        this.cancelAutofill();
        const opts = await this.begin(beginPath, body);
        if ('outcome' in opts)
            return opts;
        let cred;
        try {
            cred = await navigator.credentials.create({ publicKey: creationOptions(opts) });
        }
        catch (e) {
            if (e instanceof Error && e.name === 'InvalidStateError')
                return { outcome: 'already_registered' };
            const r = ceremonyError(e);
            if (r === noPasskey)
                return { outcome: 'no_passkey_or_cancelled' };
            return r;
        }
        if (!cred)
            return { outcome: 'no_passkey_or_cancelled' };
        return this.finish(finishPath, cred, event);
    }
}
/** Maps a WebAuthn exception to what a person can act on. */
function ceremonyError(e) {
    if (!(e instanceof Error))
        return { outcome: 'problem', problem: genericProblem(String(e)) };
    switch (e.name) {
        case 'NotAllowedError':
        case 'AbortError':
        case 'TimeoutError':
            return noPasskey;
        case 'NotSupportedError':
        case 'SecurityError':
            return { outcome: 'unsupported' };
        default:
            return { outcome: 'problem', problem: genericProblem(e.message) };
    }
}
const cancelled = {
    type: 'about:blank', title: 'Confirmation cancelled', status: 0, code: 'step_up_cancelled', fix: 'Confirm it\'s you to continue.',
};
function genericProblem(detail) {
    return { type: 'about:blank', title: 'The passkey prompt failed', status: 0, code: 'passkey_failed', detail, fix: 'Try again.' };
}
const missingCode = {
    type: 'about:blank', title: 'That link doesn\'t work', status: 0, code: 'code_invalid', fix: 'Open the link from the message again.',
};
/**
 * Reads `code` from the URL fragment and removes it from the address bar,
 * so the code is posted once and never reaches history or a Referer.
 */
function takeCodeFromFragment() {
    const loc = globalThis.location;
    if (!loc?.hash)
        return undefined;
    const params = new URLSearchParams(loc.hash.slice(1));
    const code = params.get('code') ?? undefined;
    if (code) {
        params.delete('code');
        const rest = params.toString();
        globalThis.history?.replaceState(null, '', loc.pathname + loc.search + (rest ? '#' + rest : ''));
    }
    return code;
}
function problemOutcome(problem) {
    if (problem.code === 'throttled')
        return { outcome: 'throttled', retryAfter: problem.retry_after ?? 1 };
    return { outcome: 'problem', problem };
}
/**
 * Derives a non-extractable AES-GCM key from a passkey's PRF output, for
 * secrets the server never sees. `purpose` separates keys for different
 * uses of the same passkey. It returns `unsupported` when the output is
 * missing, so the page can offer its fallback, such as a passphrase.
 */
export async function deriveKey(prfOutput, purpose) {
    if (!prfOutput || !globalThis.crypto?.subtle)
        return 'unsupported';
    const base = await crypto.subtle.importKey('raw', prfOutput, 'HKDF', false, ['deriveKey']);
    return crypto.subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt: new TextEncoder().encode('tensile-auth prf'), info: new TextEncoder().encode(purpose) }, base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}
/** Creates an auth client. */
export function createAuthClient(opts = {}) {
    return new AuthClient(opts);
}
export { toBase64url };
