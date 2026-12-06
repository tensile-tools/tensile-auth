// The auth client: ceremonies with honest outcomes, one entry point,
// step-up before the error, approvals, password-manager sync, PRF keys,
// and tab sync.

import { type Problem, ProblemError, readProblem, stepUpCodes } from './problem.ts'
import { capabilities, credentialJSON, creationOptions, pkc, requestOptions, toBase64url, type Capabilities } from './webauthn.ts'

/** The server routes the client calls. Each begin route answers WebAuthn options; each finish route takes the credential JSON. */
export interface Endpoints {
  signInBegin: string
  signInFinish: string
  signUpBegin: string
  signUpFinish: string
  stepUpBegin: string
  stepUpFinish: string
  addPasskeyBegin: string
  addPasskeyFinish: string
  signOut: string
  /** Answers `{userId, credentialIds, name?, displayName?}` for the signed-in account, for the Signal API. */
  credentials: string
  /** Takes `{code}` to finish a sign-in that needs TOTP. */
  totpVerify: string
  /** Takes `{code}` to sign in with a recovery code. */
  recoverySignIn: string
  /** Takes `{email, password}`; answers 202 for every address. */
  passwordSignUp: string
  /** Takes `{email, password}`; answers the session, or `{needs}`. */
  passwordSignIn: string
  /** Takes `{code, password?}` from a confirmation link. */
  passwordConfirm: string
  /** Takes `{email}`; answers 202 for every address. */
  passwordForgot: string
  /** Takes `{code, password, keepTokens?}` from a reset link. */
  passwordReset: string
  /** Takes `{password}` to step the session up. */
  passwordStepUp: string
  /** Takes `{current, next, endOtherSessions?}`. */
  passwordChange: string
  /** Takes `{email?, password}`. */
  passwordAdd: string
  /** Takes `{endOtherSessions?}`. */
  passwordRemove: string
  /** Takes `{email}`; answers 202. */
  emailChange: string
  /** Sends a fresh confirmation link; answers 202. */
  emailResend: string
  /** Answers `{address, verified, password, changed_at}`. */
  passwordStatus: string
  /** Answers the signed-in session. */
  me: string
  /** Answers `{uri}` to start TOTP enrolment. */
  totpEnroll: string
  /** Takes `{code}` to turn TOTP on. */
  totpConfirm: string
  /** Answers the person's own TOTP status. */
  totpStatus: string
  /** Removes the person's TOTP factor. */
  totpRemove: string
  /** Answers `{codes}`, a new set of recovery codes. */
  recoveryGenerate: string
  /** Takes `{code}`, one code typed back. */
  recoveryConfirm: string
  /** Answers `{items}`, the approvals that wait for the person. */
  approvals: string
  /** One approval; `{id}` is replaced. Its begin, finish, and deny routes add `/begin`, `/finish`, and `/deny`. */
  approval: string
  /** Answers `{current, items}`, the session tree. */
  sessions: string
  /** Revokes one session; `{id}` is replaced. */
  revokeSession: string
  /** Revokes every other device. */
  revokeOthers: string
  /** Answers `{items, chain}`; takes `?before=<seq>`. */
  activity: string
  /** Answers `{items}`, recovery sign-ins the person can undo. */
  recoverySignIns: string
  /** Takes `{session}`. */
  recoveryUndo: string
  /** Answers `{sessions}`, the session tree with each agent's sessions. Served by the tensile-auth server. */
  agentsTree: string
  /** Takes `{name, scopes}` and creates an agent. Served by the tensile-auth server. */
  agents: string
  /** One agent; `{id}` is replaced. Its delegate and revoke routes add `/delegate` and `/revoke`. */
  agent: string
  /** Takes `{name, scopes, ttl_seconds}` and creates a personal access token. */
  tokens: string
  /** Takes `{code}` and answers what claiming an agent would do. */
  claimPeek: string
  /** Takes `{code, scopes, ttl_seconds, key_thumbprint}` and claims an agent. */
  claimClaim: string
  /** One OAuth authorization request; `{id}` is replaced. Its approve and deny routes add `/approve` and `/deny`. */
  oauthRequest: string
  /** One device request; `{id}` is replaced with the user code. Its approve and deny routes add `/approve` and `/deny`. */
  deviceRequest: string
}

/** Default routes, under `base`. */
export const defaultEndpoints: Endpoints = {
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
}

export interface ClientOptions {
  /** Prefix for every endpoint, for example `https://tensile.example`. Default: same origin. */
  base?: string
  endpoints?: Partial<Endpoints>
  /** The relying party ID, for the Signal API. Default: the page's host name. */
  rpId?: string
  /** BroadcastChannel name for tab sync. Default `tensile-auth`. */
  channel?: string
  fetch?: typeof globalThis.fetch
}

/**
 * The result of a ceremony. Branch on `outcome`; every case is one a
 * person can act on.
 */
export type Outcome<T = unknown> =
  | { outcome: 'ok'; data: T }
  /** No passkey for this site, or the person closed the prompt: browsers can't tell these apart. Offer the other ways in. */
  | { outcome: 'no_passkey_or_cancelled' }
  /** This authenticator already holds a passkey for the account. */
  | { outcome: 'already_registered' }
  /** The browser has no WebAuthn, or not the feature asked for. */
  | { outcome: 'unsupported' }
  /** The account needs another factor first, for example `['totp']`: ask for it, then call `verifyTOTP`. */
  | { outcome: 'needs_factor'; needs: string[] }
  /** Too many attempts; wait `retryAfter` seconds. */
  | { outcome: 'throttled'; retryAfter: number }
  /** The server refused; show `problem.title` and `problem.fix`. */
  | { outcome: 'problem'; problem: Problem }

/** The account's address and password, from `passwordStatus`. */
export interface PasswordStatus {
  address: string
  verified: boolean
  password: boolean
  changed_at: string
}

/** The person's authenticator app, from `totpStatus`. */
export interface TOTPStatus {
  /** True when the account has a factor, confirmed or not. */
  enrolled: boolean
  /** True once the first code was accepted: the app is on. */
  confirmed: boolean
  /** True after too many wrong codes; setting it up again clears it. */
  locked: boolean
  /** When the app was set up. */
  since?: string
}

/** Session events every tab hears. */
export type SessionEvent = { type: 'signed-in' | 'signed-out' | 'stepped-up' | 'session-lost' }

/** An agent, as the account routes name it. */
export interface AgentRef {
  id: string
  name: string
  /** The type the agent reported, for example `claude-code`. Trust it only when `verified`. */
  type?: string
  verified?: boolean
}

/** An approval an agent asked the person for. */
export interface ApprovalView {
  id: string
  state: 'pending' | 'approved' | 'denied'
  agent: AgentRef | null
  action: { kind: string; resource?: string; params?: Record<string, string>; summary: string }
  expiresAt: string
}

/** An agent the person owns, as the tensile-auth server answers it. */
export interface AgentView {
  id: string
  owner: string
  name: string
  scopes: string[]
  created_at: string
}

/** A token delegated to an agent, or a personal access token. Show `token` once; the server never returns it again. */
export interface IssuedToken {
  token: string
  session: string
  agent?: string
  name?: string
  scopes: string[]
  expires_at: string
}

/** A pending OAuth authorization request, for the consent page. */
export interface AuthorizationView {
  id: string
  client: string
  client_name: string
  /** `configured`, `metadata_document`, or `registered`. */
  client_kind: string
  /** The host of a client ID metadata document. Show it, since anyone can name a client. */
  client_host?: string
  redirect_uri: string
  redirect_host: string
  resource?: string
  resource_name?: string
  /** Every scope the app asks for. Show `granted_scopes` and `withheld_scopes` instead. */
  scopes: string[]
  /** The scopes that approving grants: those the person's session holds, and the OpenID Connect scopes. */
  granted_scopes: string[]
  /** The scopes the app asks for that the person's session doesn't hold. Approving doesn't grant them; say so on the consent page. */
  withheld_scopes: string[]
  /** Warnings to show next to the approve button. */
  warnings: string[]
  /** The app asked for a fresh sign-in; approving fails with `login_required` until the person signs in again. */
  login_required: boolean
  created_at: string
  expires_at: string
}

/** A pending device request, for the device page. */
export interface DeviceRequestView {
  client: string
  client_name: string
  scopes: string[]
  /** The address of the device that asked. Show it, so people notice a request they didn't start. */
  requester?: string
  created_at: string
  expires_at: string
}

/** One live session in the person's tree. */
export interface SessionView {
  id: string
  /** `device`, `agent`, `token`, `app`, or `other`. */
  kind: string
  agent?: AgentRef
  name?: string
  client?: string
  device?: string
  userAgent?: string
  createdAt: string
  lastSeenAt: string
  expiresAt: string
  children: SessionView[]
}

/** One audit event of the person. */
export interface ActivityEvent {
  seq: number
  kind: string
  at: string
  agent?: AgentRef
  session?: string
  byAgent?: boolean
  methods?: string[]
  action?: string
  reason?: string
  count?: number
  summary?: string
  seal?: string
}

/** A page of activity and the state of the audit chain. */
export interface Activity {
  items: ActivityEvent[]
  chain: {
    /** `verified`: a check passed within 3 minutes; `tampered`: a check found a changed event; `unknown`: no check has finished; `unavailable`: checks fail. */
    state: 'verified' | 'tampered' | 'unknown' | 'unavailable'
    verified: boolean
    /** When the chain last verified, while that still counts. */
    verified_at?: string
    /** When the last check finished, and whether it couldn't run. */
    checked_at?: string
    last_check_failed: boolean
    /** How many of the listed events are sealed into the chain. */
    sealed: number
    total: number
  }
}

/** A sign-in with a recovery code that the person can still undo. */
export interface RecoverySignInView {
  session: string
  at: string
  undoBy: string
  device?: string
  changes: string[]
}

export interface StepUpOptions {
  /** Step up for one purpose only, for example `{name: 'secrets.edit', resource: 'repo:acme/api:prod'}`. */
  for?: { name: string; resource?: string }
}

export interface EnterOptions {
  /** The name typed so far, for a new account if no passkey exists. */
  name?: string
  /** Aborts a background conditional request before a modal prompt. */
  signal?: AbortSignal
}

/** Sentinel for "the browser answered that no passkey exists". */
const noPasskey = Symbol('no passkey')

export class AuthClient {
  readonly endpoints: Endpoints
  private readonly base: string
  private readonly rpId: string | undefined
  private readonly doFetch: typeof globalThis.fetch
  private readonly channel: BroadcastChannel | undefined
  private readonly listeners = new Set<(e: SessionEvent) => void>()
  private conditional: AbortController | undefined
  private fresh: Date | undefined

  constructor(opts: ClientOptions = {}) {
    this.base = opts.base ?? ''
    this.endpoints = { ...defaultEndpoints, ...opts.endpoints }
    this.rpId = opts.rpId ?? globalThis.location?.hostname
    this.doFetch = opts.fetch ?? globalThis.fetch.bind(globalThis)
    if (typeof BroadcastChannel !== 'undefined') {
      this.channel = new BroadcastChannel(opts.channel ?? 'tensile-auth')
      this.channel.onmessage = (m: MessageEvent<SessionEvent>) => this.notify(m.data, false)
    }
  }

  /** Runs `fn` on every session event in this tab and others. Returns an unsubscribe function. */
  onSessionChange(fn: (e: SessionEvent) => void): () => void {
    this.listeners.add(fn)
    return () => this.listeners.delete(fn)
  }

  /** Stops listening to other tabs. */
  close(): void {
    this.channel?.close()
  }

  /** Reports what this browser supports, to choose screens. */
  capabilities(): Promise<Capabilities> {
    return capabilities()
  }

  /** Signs in with a passkey through the browser's account chooser. */
  signIn(): Promise<Outcome> {
    return this.assert(this.endpoints.signInBegin, this.endpoints.signInFinish, {}, 'signed-in')
  }

  /** Creates an account with a passkey. */
  signUp(opts: { name: string; displayName?: string }): Promise<Outcome> {
    return this.register(this.endpoints.signUpBegin, this.endpoints.signUpFinish, opts, 'signed-in')
  }

  /** Adds a passkey to the signed-in account. */
  addPasskey(opts: { label?: string } = {}): Promise<Outcome> {
    return this.register(this.endpoints.addPasskeyBegin, this.endpoints.addPasskeyFinish, opts, undefined)
  }

  /** Confirms it's you with a passkey, for the whole session or for one purpose. */
  stepUp(opts: StepUpOptions = {}): Promise<Outcome> {
    return this.assert(this.endpoints.stepUpBegin, this.endpoints.stepUpFinish, opts.for ? { for: opts.for } : {}, 'stepped-up')
  }

  /** Finishes a sign-in that answered `needs_factor` with a TOTP code. */
  verifyTOTP(code: string): Promise<Outcome> {
    return this.postCode(this.endpoints.totpVerify, code)
  }

  /** Signs in with a recovery code. It may answer `needs_factor` when the account has TOTP. */
  signInWithRecoveryCode(code: string): Promise<Outcome> {
    return this.postCode(this.endpoints.recoverySignIn, code)
  }

  /**
   * Starts an email and password sign-up. It answers `ok` for every
   * address: the person learns what happened by email. A refusal names
   * the password rule, for example `password_too_short`.
   */
  signUpWithPassword(opts: { email: string; password: string }): Promise<Outcome> {
    return this.post(this.endpoints.passwordSignUp, opts)
  }

  /**
   * Signs in with an email address and a password. It may answer
   * `needs_factor` when the account has TOTP. Every failure is the same
   * `factor_rejected` problem. Use `<input type="password">` and allow
   * paste, so password managers work.
   */
  async signInWithPassword(opts: { email: string; password: string }): Promise<Outcome> {
    this.cancelAutofill()
    const r = await this.post(this.endpoints.passwordSignIn, opts)
    return r.outcome === 'ok' ? this.settled(r.data) : r
  }

  /**
   * Redeems the code of a confirmation link. The code comes from `code`,
   * or from the page's URL fragment (`#code=…`), which browsers don't
   * send to servers or in Referer; it is removed from the address bar
   * before the request, so it is posted once. When the answer is the
   * `confirm_sign_in` problem, ask the person to sign in, or for their
   * password, and call it again with `password`.
   */
  confirmEmail(opts: { code?: string; password?: string } = {}): Promise<Outcome> {
    const code = opts.code ?? takeCodeFromFragment()
    if (!code) return Promise.resolve(problemOutcome(missingCode))
    return this.post(this.endpoints.passwordConfirm, { code, password: opts.password })
  }

  /** Asks for a reset link. It answers `ok` for every address. */
  forgotPassword(email: string): Promise<Outcome> {
    return this.post(this.endpoints.passwordForgot, { email })
  }

  /**
   * Sets a new password with the code of a reset link, from `code` or the
   * URL fragment as for `confirmEmail`. A reset ends every session, this
   * one too; `keepTokens` keeps personal access tokens and OAuth grants.
   */
  async resetPassword(opts: { password: string; code?: string; keepTokens?: boolean }): Promise<Outcome> {
    const code = opts.code ?? takeCodeFromFragment()
    if (!code) return problemOutcome(missingCode)
    const r = await this.post(this.endpoints.passwordReset, { code, password: opts.password, keepTokens: opts.keepTokens ?? false })
    if (r.outcome === 'ok') this.notify({ type: 'signed-out' }, true)
    return r
  }

  /** Confirms it's you with your password. The server refuses it on an account with a passkey or TOTP. */
  stepUpWithPassword(password: string): Promise<Outcome> {
    return this.post(this.endpoints.passwordStepUp, { password }, 'stepped-up')
  }

  /** Changes the password, after checking the current one. */
  changePassword(opts: { current: string; next: string; endOtherSessions?: boolean }): Promise<Outcome> {
    return this.post(this.endpoints.passwordChange, opts)
  }

  /** Adds a password; `email` is needed when the account has no confirmed address. */
  addPassword(opts: { password: string; email?: string }): Promise<Outcome> {
    return this.post(this.endpoints.passwordAdd, opts)
  }

  /** Removes the password, when the account has another way to sign in. */
  removePassword(opts: { endOtherSessions?: boolean } = {}): Promise<Outcome> {
    return this.post(this.endpoints.passwordRemove, opts)
  }

  /** Asks to change the email address; the new one must be confirmed. */
  changeEmail(email: string): Promise<Outcome> {
    return this.post(this.endpoints.emailChange, { email })
  }

  /** Sends a fresh confirmation link to an unconfirmed address. */
  resendVerification(): Promise<Outcome> {
    return this.post(this.endpoints.emailResend, {})
  }

  /** Reads the account's address and whether it has a password. */
  async passwordStatus(): Promise<Outcome<PasswordStatus>> {
    const res = await this.doFetch(this.base + this.endpoints.passwordStatus, { credentials: 'same-origin' })
    if (!res.ok) return problemOutcome(await readProblem(res)) as Outcome<PasswordStatus>
    return { outcome: 'ok', data: await res.json() }
  }

  /** Reads the signed-in session. */
  me(): Promise<Outcome<{ user: string; assurance: string; methods: string[]; recoveryOnly: boolean }>> {
    return this.call('GET', this.endpoints.me)
  }

  /** Lists the approvals that wait for the person, newest first. */
  async approvals(): Promise<Outcome<ApprovalView[]>> {
    const r = await this.call<{ items: ApprovalView[] }>('GET', this.endpoints.approvals)
    return r.outcome === 'ok' ? { outcome: 'ok', data: r.data.items } : r
  }

  /** Reads one approval. */
  approval(id: string): Promise<Outcome<ApprovalView>> {
    return this.call('GET', this.path('approval', id))
  }

  /**
   * Approves an agent's request with a passkey. The passkey signs the
   * approval's challenge, which covers the exact action.
   */
  approve(id: string): Promise<Outcome> {
    const base = this.path('approval', id)
    return this.assert(base + '/begin', base + '/finish', {}, undefined)
  }

  /** Declines an agent's request. */
  deny(id: string): Promise<Outcome> {
    return this.call('POST', this.path('approval', id) + '/deny')
  }

  /** Reads the person's session tree and which session is this one. */
  sessions(): Promise<Outcome<{ current: string; items: SessionView[] }>> {
    return this.call('GET', this.endpoints.sessions)
  }

  /** Revokes one of the person's sessions and everything delegated from it. */
  revokeSession(id: string): Promise<Outcome> {
    return this.call('POST', this.path('revokeSession', id))
  }

  /** Signs out every other device. It steps up first when the server asks. */
  signOutOthers(): Promise<Outcome<{ revoked: number }>> {
    return this.call('POST', this.endpoints.revokeOthers)
  }

  /** Reads the person's latest audit events and the chain state. */
  activity(opts: { before?: number } = {}): Promise<Outcome<Activity>> {
    return this.call('GET', this.endpoints.activity + (opts.before ? `?before=${encodeURIComponent(opts.before)}` : ''))
  }

  /** Lists recovery sign-ins the person can still undo. */
  async recoverySignIns(): Promise<Outcome<RecoverySignInView[]>> {
    const r = await this.call<{ items: RecoverySignInView[] }>('GET', this.endpoints.recoverySignIns)
    return r.outcome === 'ok' ? { outcome: 'ok', data: r.data.items } : r
  }

  /** Undoes a recovery sign-in the person says wasn't them. */
  undoRecovery(session: string): Promise<Outcome<Record<string, number | boolean>>> {
    return this.call('POST', this.endpoints.recoveryUndo, { session })
  }

  /** Reads the person's sessions as a tree, with each agent's sessions under the session that delegated them. */
  agentsTree(): Promise<Outcome<{ sessions: unknown[] }>> {
    return this.call('GET', this.endpoints.agentsTree)
  }

  /** Creates an agent the person owns. */
  createAgent(opts: { name: string; scopes?: string[] }): Promise<Outcome<AgentView>> {
    return this.call('POST', this.endpoints.agents, { name: opts.name, scopes: opts.scopes ?? [] })
  }

  /** Issues a token for one of the person's agents. It steps up first when the server asks. */
  delegate(agent: string, opts: { name?: string; scopes?: string[]; ttlSeconds?: number; keyThumbprint?: string } = {}): Promise<Outcome<IssuedToken>> {
    return this.call('POST', this.path('agent', agent) + '/delegate', {
      name: opts.name ?? '', scopes: opts.scopes ?? [], ttl_seconds: opts.ttlSeconds ?? 0, key_thumbprint: opts.keyThumbprint ?? '',
    })
  }

  /** Revokes one of the person's agents and every session it holds. */
  revokeAgent(agent: string): Promise<Outcome> {
    return this.call('POST', this.path('agent', agent) + '/revoke')
  }

  /** Creates a personal access token. It steps up first when the server asks. */
  createToken(opts: { name: string; scopes?: string[]; ttlSeconds?: number }): Promise<Outcome<IssuedToken>> {
    return this.call('POST', this.endpoints.tokens, { name: opts.name, scopes: opts.scopes ?? [], ttl_seconds: opts.ttlSeconds ?? 0 })
  }

  /** Reads what claiming an agent with a claim code would do, and the words the agent shows, without claiming it. */
  peekClaim(code: string): Promise<Outcome<{ agent: Record<string, unknown>; words: string }>> {
    return this.call('POST', this.endpoints.claimPeek, { code })
  }

  /** Claims an agent that signed up by itself. */
  claimAgent(code: string, opts: { scopes?: string[]; ttlSeconds?: number; keyThumbprint?: string } = {}): Promise<Outcome<AgentView>> {
    return this.call('POST', this.endpoints.claimClaim, {
      code, scopes: opts.scopes ?? [], ttl_seconds: opts.ttlSeconds ?? 0, key_thumbprint: opts.keyThumbprint ?? '',
    })
  }

  /** Reads a pending OAuth authorization request, for the consent page. */
  authorization(id: string): Promise<Outcome<AuthorizationView>> {
    return this.call('GET', this.path('oauthRequest', id))
  }

  /** Approves an OAuth authorization request and answers where to send the browser. It steps up first when the server asks. */
  approveAuthorization(id: string): Promise<Outcome<{ redirect_to: string }>> {
    return this.call('POST', this.path('oauthRequest', id) + '/approve')
  }

  /** Denies an OAuth authorization request and answers where to send the browser. */
  denyAuthorization(id: string): Promise<Outcome<{ redirect_to: string }>> {
    return this.call('POST', this.path('oauthRequest', id) + '/deny')
  }

  /** Reads the pending device request for the code the person typed. */
  deviceRequest(userCode: string): Promise<Outcome<DeviceRequestView>> {
    return this.call('GET', this.path('deviceRequest', userCode))
  }

  /** Approves the device request for a user code. It steps up first when the server asks. */
  approveDevice(userCode: string): Promise<Outcome> {
    return this.call('POST', this.path('deviceRequest', userCode) + '/approve')
  }

  /** Denies the device request for a user code. */
  denyDevice(userCode: string): Promise<Outcome> {
    return this.call('POST', this.path('deviceRequest', userCode) + '/deny')
  }

  /** Starts TOTP enrolment and answers the `otpauth://` URI. */
  enrollTOTP(): Promise<Outcome<{ uri: string }>> {
    return this.call('POST', this.endpoints.totpEnroll)
  }

  /** Turns TOTP on with a code from the app. */
  confirmTOTP(code: string): Promise<Outcome> {
    return this.call('POST', this.endpoints.totpConfirm, { code })
  }

  /** Answers whether the person's authenticator app is on, locked, or not set up. */
  totpStatus(): Promise<Outcome<TOTPStatus>> {
    return this.call('GET', this.endpoints.totpStatus)
  }

  /** Removes the person's authenticator app. It steps up first when the server asks for a fresh sign-in. */
  removeTOTP(): Promise<Outcome<TOTPStatus>> {
    return this.call('POST', this.endpoints.totpRemove)
  }

  /** Makes a new set of recovery codes, which replaces the old set. */
  generateRecoveryCodes(): Promise<Outcome<{ codes: string[] }>> {
    return this.call('POST', this.endpoints.recoveryGenerate)
  }

  /** Checks one recovery code typed back, so the person proves they saved the set. */
  confirmRecoveryCodes(code: string): Promise<Outcome> {
    return this.call('POST', this.endpoints.recoveryConfirm, { code })
  }

  private path(name: 'approval' | 'revokeSession' | 'agent' | 'oauthRequest' | 'deviceRequest', id: string): string {
    return this.endpoints[name].replace('{id}', encodeURIComponent(id))
  }

  /**
   * Calls an account route like `fetch` does, stepping up when the server
   * asks, and turns the answer into an outcome instead of throwing.
   */
  private async call<T = unknown>(method: string, path: string, body?: unknown): Promise<Outcome<T>> {
    const init: RequestInit = { method }
    if (body !== undefined) {
      init.headers = { 'content-type': 'application/json' }
      init.body = JSON.stringify(body)
    }
    try {
      const res = await this.fetch(path, init)
      const data = res.headers.get('content-type')?.includes('json') ? await res.json() : undefined
      return { outcome: 'ok', data: data as T }
    } catch (e) {
      if (e instanceof ProblemError) return problemOutcome(e.problem) as Outcome<T>
      throw e
    }
  }

  /** Posts JSON and turns the answer into an outcome. */
  private async post(path: string, body: unknown, event?: SessionEvent['type']): Promise<Outcome> {
    const res = await this.doFetch(this.base + path, {
      method: 'POST', credentials: 'same-origin',
      headers: { 'content-type': 'application/json' }, body: JSON.stringify(body),
    })
    this.readFresh(res)
    if (!res.ok) return problemOutcome(await readProblem(res))
    const data = res.headers.get('content-type')?.includes('json') ? await res.json() : undefined
    if (event) this.notify({ type: event }, true)
    return { outcome: 'ok', data }
  }

  private async postCode(path: string, code: string): Promise<Outcome> {
    const res = await this.doFetch(this.base + path, {
      method: 'POST', credentials: 'same-origin',
      headers: { 'content-type': 'application/json' }, body: JSON.stringify({ code }),
    })
    if (!res.ok) return problemOutcome(await readProblem(res))
    return this.settled(await res.json())
  }

  /** Turns a successful finish into ok, or needs_factor when the server asks for more. */
  private settled(data: unknown): Outcome {
    const needs = (data as { needs?: string[] } | undefined)?.needs
    if (Array.isArray(needs) && needs.length > 0) return { outcome: 'needs_factor', needs }
    this.notify({ type: 'signed-in' }, true)
    return { outcome: 'ok', data }
  }

  /** Signs out of this session in every tab. */
  async signOut(): Promise<void> {
    await this.doFetch(this.base + this.endpoints.signOut, { method: 'POST', credentials: 'same-origin' })
    this.notify({ type: 'signed-out' }, true)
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
  async enter(opts: EnterOptions = {}): Promise<Outcome> {
    this.cancelAutofill()
    const caps = await capabilities()
    if (!caps.webauthn) return { outcome: 'unsupported' }
    return this.assert(this.endpoints.signInBegin, this.endpoints.signInFinish, {}, 'signed-in',
      caps.immediateGet ? 'immediate' : undefined, opts.signal)
  }

  /**
   * Offers passkeys in the autofill of an input with
   * `autocomplete="username webauthn"`. It resolves when the person picks
   * one, and is cancelled by any other ceremony this client starts.
   */
  async autofill(): Promise<Outcome> {
    const caps = await capabilities()
    if (!caps.conditionalGet) return { outcome: 'unsupported' }
    this.cancelAutofill()
    this.conditional = new AbortController()
    return this.assert(this.endpoints.signInBegin, this.endpoints.signInFinish, {}, 'signed-in', 'conditional', this.conditional.signal)
  }

  /**
   * Until when the session passes step-up checks, from the server's
   * Tensile-Auth-Fresh-Until header on the last response, or undefined.
   * Show it as a timer, or prompt before a sensitive action.
   */
  get freshUntil(): Date | undefined {
    return this.fresh
  }

  /**
   * `fetch` that answers refusals the way a person would: on a step-up
   * challenge it runs the step-up (for the challenge's purpose, if any)
   * and retries once. Any other failure throws a `ProblemError`. A 401
   * tells every tab the session is gone.
   */
  async fetch(input: string, init: RequestInit & { stepUpFirst?: boolean } = {}): Promise<Response> {
    const { stepUpFirst, ...rest } = init
    init = rest
    if (stepUpFirst && !(this.fresh && this.fresh.getTime() > Date.now())) {
      const step = await this.stepUp()
      if (step.outcome !== 'ok') throw new ProblemError(step.outcome === 'problem' ? step.problem : cancelled)
    }
    const res = await this.doFetch(this.base + input, { credentials: 'same-origin', ...init })
    this.readFresh(res)
    if (res.ok) return res
    const problem = await readProblem(res)
    if (res.status === 401 && problem.code === 'unauthenticated') this.notify({ type: 'session-lost' }, true)
    if (stepUpCodes.has(problem.code) && problem.challenge?.satisfy_with.includes('passkey')) {
      const step = await this.stepUp({ for: problem.challenge.purpose })
      if (step.outcome === 'ok') {
        const again = await this.doFetch(this.base + input, { credentials: 'same-origin', ...init })
        if (again.ok) return again
        throw new ProblemError(await readProblem(again))
      }
    }
    throw new ProblemError(problem)
  }

  /**
   * Tells password managers which of this account's passkeys still exist
   * and the account's current name, through the WebAuthn Signal API, so
   * they stop offering removed passkeys. Call it after sign-in, after
   * removing a passkey, and after a rename. It does nothing where the
   * browser lacks the API.
   */
  async syncPasskeys(): Promise<void> {
    const p = pkc()
    if (!p?.signalAllAcceptedCredentials || !this.rpId) return
    const res = await this.doFetch(this.base + this.endpoints.credentials, { credentials: 'same-origin' })
    if (!res.ok) return
    const info = (await res.json()) as { userId: string; credentialIds: string[]; name?: string; displayName?: string }
    await p.signalAllAcceptedCredentials({ rpId: this.rpId, userId: info.userId, allAcceptedCredentialIds: info.credentialIds })
    if (info.name && p.signalCurrentUserDetails) {
      await p.signalCurrentUserDetails({ rpId: this.rpId, userId: info.userId, name: info.name, displayName: info.displayName ?? info.name })
    }
  }

  private readFresh(res: Response): void {
    const until = res.headers.get('tensile-auth-fresh-until')
    if (until) this.fresh = new Date(until)
    else if (res.headers.has('tensile-auth-assurance')) this.fresh = undefined
  }

  private cancelAutofill(): void {
    this.conditional?.abort()
    this.conditional = undefined
  }

  private notify(e: SessionEvent, broadcast: boolean): void {
    for (const fn of this.listeners) fn(e)
    if (broadcast) this.channel?.postMessage(e)
  }

  private async begin(path: string, body: unknown): Promise<Record<string, unknown> | Outcome> {
    const res = await this.doFetch(this.base + path, {
      method: 'POST', credentials: 'same-origin',
      headers: { 'content-type': 'application/json' }, body: JSON.stringify(body),
    })
    if (!res.ok) return problemOutcome(await readProblem(res))
    return (await res.json()) as Record<string, unknown>
  }

  private async finish(path: string, cred: PublicKeyCredential, event: SessionEvent['type'] | undefined): Promise<Outcome> {
    const res = await this.doFetch(this.base + path, {
      method: 'POST', credentials: 'same-origin',
      headers: { 'content-type': 'application/json' }, body: JSON.stringify(credentialJSON(cred)),
    })
    if (!res.ok) {
      // A rejection is generic on purpose: it can mean an expired ceremony
      // or a failed check as well as a removed passkey. Signalling the
      // passkey as unknown here could make a password manager delete one
      // that still works, so only syncPasskeys tells it what exists.
      return problemOutcome(await readProblem(res))
    }
    const data = res.headers.get('content-type')?.includes('json') ? await res.json() : undefined
    if (event === 'signed-in') return this.settled(data)
    if (event) this.notify({ type: event }, true)
    return { outcome: 'ok', data }
  }

  private async assert(beginPath: string, finishPath: string, body: unknown, event: SessionEvent['type'] | undefined,
    mediation?: 'conditional' | 'immediate', signal?: AbortSignal): Promise<Outcome> {
    if (!pkc() || !globalThis.navigator?.credentials) return { outcome: 'unsupported' }
    if (mediation !== 'conditional') this.cancelAutofill()
    const opts = await this.begin(beginPath, body)
    if ('outcome' in opts) return opts as Outcome
    let cred: Credential | null
    try {
      // "immediate" is newer than the DOM types: the browser answers at once
      // when no passkey exists instead of showing a prompt.
      const req = { publicKey: requestOptions(opts), signal, mediation } as unknown as CredentialRequestOptions
      cred = await navigator.credentials.get(req)
    } catch (e) {
      // Some browsers report immediate mediation in getClientCapabilities
      // but reject the value itself: fall back to the normal prompt.
      if (mediation === 'immediate' && e instanceof TypeError) {
        return this.assert(beginPath, finishPath, body, event, undefined, signal)
      }
      const r = ceremonyError(e)
      if (r === noPasskey) return { outcome: 'no_passkey_or_cancelled' }
      return r
    }
    if (cred === null) return { outcome: 'no_passkey_or_cancelled' }
    return this.finish(finishPath, cred as PublicKeyCredential, event)
  }

  private async register(beginPath: string, finishPath: string, body: unknown, event: SessionEvent['type'] | undefined): Promise<Outcome> {
    if (!pkc() || !globalThis.navigator?.credentials) return { outcome: 'unsupported' }
    this.cancelAutofill()
    const opts = await this.begin(beginPath, body)
    if ('outcome' in opts) return opts as Outcome
    let cred: Credential | null
    try {
      cred = await navigator.credentials.create({ publicKey: creationOptions(opts) })
    } catch (e) {
      if (e instanceof Error && e.name === 'InvalidStateError') return { outcome: 'already_registered' }
      const r = ceremonyError(e)
      if (r === noPasskey) return { outcome: 'no_passkey_or_cancelled' }
      return r
    }
    if (!cred) return { outcome: 'no_passkey_or_cancelled' }
    return this.finish(finishPath, cred as PublicKeyCredential, event)
  }
}

/** Maps a WebAuthn exception to what a person can act on. */
function ceremonyError(e: unknown): typeof noPasskey | Outcome {
  if (!(e instanceof Error)) return { outcome: 'problem', problem: genericProblem(String(e)) }
  switch (e.name) {
    case 'NotAllowedError':
    case 'AbortError':
    case 'TimeoutError':
      return noPasskey
    case 'NotSupportedError':
    case 'SecurityError':
      return { outcome: 'unsupported' }
    default:
      return { outcome: 'problem', problem: genericProblem(e.message) }
  }
}

const cancelled: Problem = {
  type: 'about:blank', title: 'Confirmation cancelled', status: 0, code: 'step_up_cancelled', fix: 'Confirm it\'s you to continue.',
}

function genericProblem(detail: string): Problem {
  return { type: 'about:blank', title: 'The passkey prompt failed', status: 0, code: 'passkey_failed', detail, fix: 'Try again.' }
}

const missingCode: Problem = {
  type: 'about:blank', title: 'That link doesn\'t work', status: 0, code: 'code_invalid', fix: 'Open the link from the message again.',
}

/**
 * Reads `code` from the URL fragment and removes it from the address bar,
 * so the code is posted once and never reaches history or a Referer.
 */
function takeCodeFromFragment(): string | undefined {
  const loc = globalThis.location
  if (!loc?.hash) return undefined
  const params = new URLSearchParams(loc.hash.slice(1))
  const code = params.get('code') ?? undefined
  if (code) {
    params.delete('code')
    const rest = params.toString()
    globalThis.history?.replaceState(null, '', loc.pathname + loc.search + (rest ? '#' + rest : ''))
  }
  return code
}

function problemOutcome(problem: Problem): Outcome {
  if (problem.code === 'throttled') return { outcome: 'throttled', retryAfter: problem.retry_after ?? 1 }
  return { outcome: 'problem', problem }
}

/**
 * Derives a non-extractable AES-GCM key from a passkey's PRF output, for
 * secrets the server never sees. `purpose` separates keys for different
 * uses of the same passkey. It returns `unsupported` when the output is
 * missing, so the page can offer its fallback, such as a passphrase.
 */
export async function deriveKey(prfOutput: ArrayBuffer | undefined, purpose: string): Promise<CryptoKey | 'unsupported'> {
  if (!prfOutput || !globalThis.crypto?.subtle) return 'unsupported'
  const base = await crypto.subtle.importKey('raw', prfOutput, 'HKDF', false, ['deriveKey'])
  return crypto.subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt: new TextEncoder().encode('tensile-auth prf'), info: new TextEncoder().encode(purpose) },
    base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt'],
  )
}

/** Creates an auth client. */
export function createAuthClient(opts: ClientOptions = {}): AuthClient {
  return new AuthClient(opts)
}

export { toBase64url }
