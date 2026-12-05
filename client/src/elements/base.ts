// The base of every element: options from attributes, properties, and
// configure(); the shadow root and its styles; text; events; focus; and
// the live region.

import { type AuthClient, createAuthClient, type Outcome } from '../client.ts'
import { attrName, fromAttr, onAccent, optionNames, type Options, resolve } from './config.ts'
import { css, fontFaces } from './styles.ts'
import { withReturnTo } from './returnto.ts'
import { english, fill, plain, runs } from './text.ts'

/** HTML that is already safe to insert. */
export class Html {
  readonly s: string
  constructor(s: string) {
    this.s = s
  }
  toString(): string {
    return this.s
  }
}

/** Escapes text for HTML. */
export const esc = (s: string) =>
  s.replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', '\'': '&#39;' })[c] as string)

const toHTML = (v: unknown): string => {
  if (v === undefined || v === null || v === false) return ''
  if (v instanceof Html) return v.s
  if (Array.isArray(v)) return v.map(toHTML).join('')
  return esc(String(v))
}

/** A template tag that escapes every value that isn't Html. */
export function html(strings: TemplateStringsArray, ...vals: unknown[]): Html {
  let out = strings[0]
  vals.forEach((v, i) => { out += toHTML(v) + strings[i + 1] })
  return new Html(out)
}

/** Values for a text template: text, which is escaped, or Html. */
export type Vars = Record<string, string | number | Html>

/** Fills {name} values in a run's text, escaping text values. */
function fillHtml(text: string, vars: Vars): string {
  return text.split(/(\{\w+\})/).map(part => {
    const m = /^\{(\w+)\}$/.exec(part)
    return m ? toHTML(vars[m[1]] ?? '') : esc(part)
  }).join('')
}

/** Renders a text template: [join] grey, *ok* green, !warn! orange, and values. */
export function rich(template: string, vars: Vars): Html {
  return new Html(runs(template).map(r => {
    switch (r.kind) {
      case 'value': return toHTML(vars[r.name ?? ''] ?? '')
      case 'join': return `<span class="j">${fillHtml(r.text, vars)}</span>`
      case 'ok': return `<span class="ok">${fillHtml(r.text, vars)}</span>`
      case 'warn': return `<span class="warn">${fillHtml(r.text, vars)}</span>`
      default: return fillHtml(r.text, vars)
    }
  }).join(''))
}

let global: Partial<Options> = {}
let sharedClient: AuthClient | undefined
const live = new Set<TensileElement>()

/** The options and client every element starts from. */
export interface GlobalConfig extends Partial<Options> {
  /** The client every element uses, unless it has its own. Default: `createAuthClient()`. */
  client?: AuthClient
}

/**
 * Sets options for every element on the page, and the client they share.
 * An element's own `config`, properties, and attributes win over these.
 * Calling it again merges, and every element renders again.
 */
export function configure(c: GlobalConfig): void {
  const { client, ...opts } = c
  global = { ...global, ...opts, text: { ...global.text, ...opts.text } }
  for (const el of live) el.update()
  if (client && client !== sharedClient) {
    sharedClient = client
    for (const el of live) el.reload()
  }
}

/**
 * The element that shows the signed-out prompt for its client. Every
 * element that follows the session and shares a client lost the session
 * at the same moment, so one prompt is enough: the first of them in
 * document order shows it, and the others collapse until the next
 * sign-in.
 */
function promptOwner(c: AuthClient): TensileElement | undefined {
  let first: TensileElement | undefined
  for (const el of live) {
    if (!el.isConnected || !el.wantsPrompt() || el.client !== c) continue
    if (!first || before(el, first)) first = el
  }
  return first
}

/** Reports whether a comes before b in the document. */
function before(a: Node, b: Node): boolean {
  if (typeof a.compareDocumentPosition !== 'function') return false
  return (a.compareDocumentPosition(b) & 4) !== 0 // Node.DOCUMENT_POSITION_FOLLOWING
}

/** Renders every other element that shares c, so the prompt moves to the right one. */
function settlePrompt(c: AuthClient, except: TensileElement): void {
  for (const el of live) if (el !== except && el.client === c && el.wantsPrompt()) el.update()
}

let sheet: CSSStyleSheet | undefined
let fontsAdded = false

/** Adds the bundled fonts to the document once. @font-face doesn't work inside a shadow root. */
function addFonts(): void {
  if (fontsAdded || typeof document === 'undefined' || !('adoptedStyleSheets' in document)) return
  fontsAdded = true
  const s = new CSSStyleSheet()
  s.replaceSync(fontFaces(new URL('../fonts/', import.meta.url).href))
  document.adoptedStyleSheets = [...document.adoptedStyleSheets, s]
}

/** The element-specific attributes each element observes, besides the options. */
export type ElementAttrs = readonly string[]

/** The base class of the elements. */
export abstract class TensileElement extends HTMLElement {
  /** Attributes this element reads besides the options. */
  static attrs: ElementAttrs = []

  static get observedAttributes(): string[] {
    return [...optionNames.map(attrName), ...this.attrs]
  }

  /** The state the element shows, such as `start` or `done`. */
  protected state = 'start'
  /** An error to show, or empty. */
  protected error = ''
  /** A message that isn't an error, such as "a link is on its way", or empty. */
  protected notice = ''
  /** What the person typed, by input name. */
  protected values: Record<string, string> = {}
  /** True while a request runs; actions wait. */
  protected busy = false
  protected readonly root: ShadowRoot
  private readonly view: HTMLElement
  private readonly liveRegion: HTMLElement
  private readonly dyn: CSSStyleSheet
  private focusNext = false
  /** True after the session ended, until the next sign-in. */
  private lost = false
  /** The load generation: every session change bumps it, so a load that started before drops its result. */
  private gen = 0
  private started = false
  /** Options set as properties. */
  _props: Partial<Record<keyof Options, unknown>> = {}
  private ownConfig: Partial<Options> | undefined
  private ownClient: AuthClient | undefined

  constructor() {
    super()
    this.root = this.attachShadow({ mode: 'open' })
    if (!sheet) {
      sheet = new CSSStyleSheet()
      sheet.replaceSync(css)
    }
    this.dyn = new CSSStyleSheet()
    this.root.adoptedStyleSheets = [sheet, this.dyn]
    this.view = document.createElement('div')
    this.view.setAttribute('part', 'root')
    this.liveRegion = document.createElement('p')
    this.liveRegion.className = 'vh'
    this.liveRegion.setAttribute('role', 'status')
    this.liveRegion.setAttribute('aria-live', 'polite')
    this.root.append(this.view, this.liveRegion)
    this.root.addEventListener('click', e => {
      const t = (e.target as Element).closest<HTMLElement>('[data-do]')
      if (!t || t.tagName === 'FORM' || t.getAttribute('aria-disabled') === 'true') return
      e.preventDefault()
      void this.run(t.dataset.do as string, t)
    })
    this.root.addEventListener('submit', e => {
      e.preventDefault()
      const f = e.target as HTMLFormElement
      void this.run(f.dataset.do ?? '', f)
    })
    this.root.addEventListener('input', e => {
      const t = e.target as HTMLInputElement
      if (t.name) this.values[t.name] = t.value
    })
  }

  /** Options for this element only, as one object. */
  get config(): Partial<Options> | undefined {
    return this.ownConfig
  }

  set config(c: Partial<Options> | undefined) {
    this.ownConfig = c
    this.update()
  }

  /** The auth client this element uses. Default: the one `configure` set, or `createAuthClient()`. */
  get client(): AuthClient {
    return this.ownClient ?? (sharedClient ??= createAuthClient())
  }

  set client(c: AuthClient) {
    this.ownClient = c
  }

  /** The options in force: defaults, then configure(), then `config`, then properties, then attributes. */
  get options(): Options {
    const attrs: Record<string, unknown> = {}
    for (const k of optionNames) attrs[k] = fromAttr(k, this.getAttribute(attrName(k)))
    return resolve(global, this.ownConfig, this._props, attrs)
  }

  connectedCallback(): void {
    // A property set before the element was defined hides the accessor.
    for (const k of optionNames) {
      if (Object.prototype.hasOwnProperty.call(this, k)) {
        const v = (this as unknown as Record<string, unknown>)[k]
        delete (this as unknown as Record<string, unknown>)[k]
        ;(this as unknown as Record<string, unknown>)[k] = v
      }
    }
    addFonts()
    live.add(this)
    if (this.followsSession && !this.offSession) {
      this.offSession = this.client.onSessionChange(e => this.sessionChanged(e.type))
    }
    this.update()
    // Load after the current task, so configure() in a module script
    // sets the client first.
    setTimeout(() => {
      this.started = true
      if (this.isConnected && this.on(this.options)) void this.load()
    })
  }

  disconnectedCallback(): void {
    live.delete(this)
    this.offSession?.()
    this.offSession = undefined
    if (this.lost) settlePrompt(this.client, this)
  }

  attributeChangedCallback(name: string, old: string | null, next: string | null): void {
    if (old === next || !this.isConnected) return
    this.update()
    if (this.started && (this.constructor as typeof TensileElement).attrs.includes(name) && this.on(this.options)) void this.load()
  }

  /** Whether the element shows at all under o; a section turned off hides it. */
  protected on(_o: Options): boolean {
    return true
  }

  /** Loads again, for example after the client changes. It does nothing while signed out. */
  reload(): void {
    if (this.isConnected && !this.lost && this.on(this.options)) void this.load()
  }

  /**
   * Follows the session. When it ends, by sign-out, expiry, or a
   * revocation in any tab, the element forgets what it loaded at once and
   * shows the signed-out state. It never fetches then: a fetch would get
   * 401 and report the lost session again. It loads once more only after
   * the next sign-in, which clears the flag.
   */
  private sessionChanged(type: string): void {
    if (!this.followsSession || type === 'stepped-up') return
    if (type === 'signed-in') {
      // Someone signed in, perhaps another person: drop the earlier data
      // and show the loading state before loading theirs.
      this.gen++
      this.lost = false
      this.forget()
      this.values = {}
      this.error = ''
      this.notice = ''
      this.state = 'start'
      this.update()
      this.reload()
      return
    }
    if (type !== 'signed-out' && type !== 'session-lost') return
    this.gen++
    if (this.lost) return
    this.lost = true
    this.forget()
    this.values = {}
    this.error = ''
    this.notice = ''
    this.state = 'start'
    this.update()
    settlePrompt(this.client, this)
  }

  /** True while this element would show the signed-out prompt, if it owned it. */
  wantsPrompt(): boolean {
    return this.lost && this.isConnected && this.on(this.options)
  }

  /** True while the session that the element showed has ended. */
  protected get signedOut(): boolean {
    return this.lost
  }

  /** The load generation now. A load reads it before it awaits, and passes it to `stale` after. */
  protected get generation(): number {
    return this.gen
  }

  /** Whether a load that started at generation g must drop its result: the session changed since, or ended. */
  protected stale(g: number): boolean {
    return g !== this.gen || this.lost
  }

  /** Drops every piece of the person's data that the element loaded. */
  protected forget(): void {}

  /** The signed-out state: what ended, and a way to sign in. */
  protected signedOutBody(o: Options): Html {
    return html`${this.heading(o, this.r('signedOut.headline'), this.t('signedOut.title'))}${this.signInActions(o)}`
  }

  /**
   * The ways to sign in from a signed-out state: a passkey, unless the
   * app turned passkeys off, and a link to `sign-in-href` when it is set.
   */
  protected signInActions(o: Options, fine?: string): Html {
    const href = sameOrigin(this.getAttribute('sign-in-href'))
    const other = href ? withReturnTo(href, location.pathname + location.search) : ''
    const pk = o.methods !== 'password'
    const link = other ? html`<a class="${pk ? 'lnk' : 'btn fill'}" part="${pk ? 'link' : 'button button-primary'}" href="${other}"${pk ? '' : html` data-autofocus`}>${this.t(pk ? 'signedOut.other' : 'signIn.submit')}</a>` : ''
    const fallback = !pk && !other ? html`<p class="fine">${this.t('signedOut.reload')}</p>` : ''
    return html`<div class="body">${fine ? html`<p class="fine">${fine}</p>` : ''}${fallback}
${this.err()}
<div class="acts">${pk ? html`<button class="btn fill" type="button" part="button button-primary" data-do="session-sign-in" data-key="session-sign-in" data-autofocus>${this.t('signIn.passkey')}</button>` : ''}${link}</div></div>`
  }

  /** The state before the first load: the element's title, and a quiet line that says it is loading. */
  protected loadingBody(o: Options, title: string): Html {
    const failed = this.error !== ''
    return html`${this.heading(o, html`${title}`, title)}<div class="body">${failed
      ? html`${this.err()}<div class="acts"><button class="btn plain" type="button" part="button" data-do="retry" data-key="retry" data-autofocus>${this.t('tryAgain')}</button></div>`
      : html`<p class="cap" role="status">${this.t('loading')}</p>`}</div>`
  }

  /** Signs in again with a passkey from the signed-out state. */
  private async signInAgain(): Promise<void> {
    const g = this.gen
    const r = await this.client.enter()
    if (r.outcome !== 'ok') return this.failWith(r)
    // The client announces the sign-in, which reloads the element once.
    // Without that announcement, the generation is unchanged: do it here.
    if (g === this.gen) this.sessionChanged('signed-in')
  }

  /** Loads what the element shows. */
  protected async load(): Promise<void> {}

  /** Runs action `name`, started by `from`. */
  protected abstract act(name: string, from: HTMLElement): Promise<void>

  /** Renders the element's content under the frame. */
  protected abstract body(o: Options): Html

  /** True for elements that turn into a page section when wide. */
  protected wide = false
  /** True for elements that load the signed-in person's data again when the session changes, in any tab. */
  protected followsSession = false
  private offSession: (() => void) | undefined

  private async run(name: string, from: HTMLElement): Promise<void> {
    if (this.busy) return
    this.busy = true
    this.setAttribute('aria-busy', 'true')
    try {
      if (name === 'session-sign-in') await this.signInAgain()
      else if (name === 'retry') {
        this.error = ''
        this.update()
        await this.load()
        this.focusNext = true
        this.update()
      } else await this.act(name, from)
    } finally {
      this.busy = false
      this.removeAttribute('aria-busy')
    }
  }

  /** Renders again with the options in force. */
  update(): void {
    if (!this.isConnected) return
    const o = this.options
    for (const k of ['theme', 'density', 'radius', 'font', 'headline'] as const) this.setAttribute('data-' + k, o[k])
    const accent = o.accent === 'ink' ? '' : `--_accent:${o.accent};--_on-accent:${onAccent(o.accent)};`
    this.dyn.replaceSync(`:host{${accent}}`)
    if (!this.on(o)) {
      this.setAttribute('data-off', '')
      this.view.replaceChildren()
      return
    }
    this.removeAttribute('data-off')
    const key = (this.root.activeElement as HTMLElement | null)?.dataset?.key
    // Only one element per client shows the signed-out prompt; the others collapse.
    if (this.lost && promptOwner(this.client) !== this) {
      this.setAttribute('data-off', '')
      this.view.replaceChildren()
      return
    }
    this.view.className = this.wide ? 'wide' : ''
    this.view.innerHTML = this.frame(o, this.lost ? this.signedOutBody(o) : this.body(o)).s
    this.rendered()
    const again = key ? this.view.querySelector<HTMLElement>(`[data-key="${CSS.escape(key)}"]`) : null
    if (this.focusNext) {
      this.focusNext = false
      const target = this.view.querySelector<HTMLElement>('[data-autofocus]') ?? this.view.querySelector<HTMLElement>('#h')
      target?.focus()
    } else if (again && !again.hasAttribute('disabled')) {
      again.focus()
    }
  }

  /** Runs after each render, for measuring. */
  protected rendered(): void {}

  /** Moves to state s, clears the error, renders, and moves focus to the new content. */
  protected go(s: string): void {
    this.state = s
    this.error = ''
    this.notice = ''
    this.focusNext = true
    this.update()
  }

  /** Shows an error, announced by its role="alert". */
  protected fail(msg: string): void {
    this.error = msg
    this.notice = ''
    this.update()
    this.view.querySelector<HTMLElement>('[aria-invalid="true"]')?.focus()
  }

  /** Announces msg to screen readers without moving focus. */
  protected announce(msg: string): void {
    this.liveRegion.textContent = ''
    requestAnimationFrame(() => { this.liveRegion.textContent = msg })
  }

  /**
   * Dispatches a DOM event that bubbles out of the shadow root. It
   * returns false when a listener called preventDefault on a cancelable
   * event.
   */
  protected emit(name: string, detail: unknown = {}, cancelable = false): boolean {
    return this.dispatchEvent(new CustomEvent(name, { detail, bubbles: true, composed: true, cancelable }))
  }

  /** The template for key, from the `text` option or English. */
  protected tpl(key: string): string {
    return this.options.text[key] ?? english[key] ?? key
  }

  /** The plain text for key, with {appName} and vars filled. */
  protected t(key: string, vars: Record<string, string | number> = {}): string {
    return plain(this.tpl(key), { appName: this.app(), ...vars })
  }

  /** The rendered text for key. */
  protected r(key: string, vars: Vars = {}): Html {
    return rich(this.tpl(key), { appName: this.app(), ...vars })
  }

  /** Renders a template that isn't a key, such as one chosen at run time. */
  protected rt(template: string, vars: Vars = {}): Html {
    return rich(template, { appName: this.app(), ...vars })
  }

  protected app(): string {
    return this.options.appName.trim() || 'Acme'
  }

  /** What to show for an outcome that isn't ok. */
  protected explain(r: Outcome<unknown>): string {
    switch (r.outcome) {
      case 'problem': return [r.problem.title, r.problem.fix].filter(Boolean).join('. ').replace(/\.\./g, '.')
      case 'throttled': return this.t('throttled', { seconds: r.retryAfter })
      case 'unsupported': return this.t('passkey.unsupported')
      case 'no_passkey_or_cancelled': return this.t('passkey.none')
      case 'already_registered': return this.t('passkey.exists')
      default: return this.t('failed')
    }
  }

  /** Shows a failed outcome and dispatches `problem`. */
  protected failWith(r: Outcome<unknown>): void {
    this.emit('problem', r)
    this.fail(this.explain(r))
  }

  /** The frame: the app header, then the body. */
  private frame(o: Options, inner: Html): Html {
    let mark: Html | string = ''
    if (o.logo === 'letter') mark = html`<span class="lm" aria-hidden="true">${this.app()[0].toUpperCase()}</span>`
    if (o.logo === 'image' && o.logoSrc) mark = html`<img class="li" src="${o.logoSrc}" alt="">`
    return html`<div class="scr" part="frame" role="group" aria-labelledby="h"><div class="app" part="header">${mark}<span>${this.app()}</span></div>${inner}</div>`
  }

  /** The headline: the large sentence, or a quiet title with an optional lead. */
  protected heading(o: Options, sentence: Html, title: string, lead?: Html | string): Html {
    if (o.headline === 'title') {
      return html`<div class="ttl"><h2 id="h" tabindex="-1" part="headline">${title}</h2>${lead ? html`<p class="lead">${lead}</p>` : ''}</div>`
    }
    return html`<h2 id="h" class="say" tabindex="-1" part="headline">${sentence}</h2>`
  }

  /** The error paragraph, or a notice that isn't an error, when there is one. */
  protected err(): Html | string {
    if (this.error) return html`<p class="err" id="err" role="alert" part="error">${this.error}</p>`
    return this.notice ? html`<p class="note" role="status">${this.notice}</p>` : ''
  }

  /** A finished state: a chip, a sentence, and an optional link. */
  protected done(chip: string, tone: string, text: Html | string, back?: { label: string; action: string }): Html {
    return html`<div class="done"><span class="chip ${tone}" part="chip">${chip}</span><p>${text}</p>${back ? html`<button class="lnk" type="button" part="link" data-do="${back.action}" data-autofocus>${back.label}</button>` : ''}</div>`
  }

  /** A labelled input. */
  protected field(name: string, label: string, attrs: Html, opts: { hint?: string; after?: Html; invalid?: boolean } = {}): Html {
    const id = 'f-' + name
    const hint = opts.hint ? html`<p class="hint" id="${id}-hint">${opts.hint}</p>` : ''
    const described = [opts.hint ? id + '-hint' : '', opts.invalid && this.error ? 'err' : ''].filter(Boolean).join(' ')
    return html`<div class="f" part="field"><label for="${id}">${label}</label><div class="fi"><input id="${id}" name="${name}" part="input" value="${this.values[name] ?? ''}" ${attrs}${opts.invalid && this.error ? html` aria-invalid="true"` : ''}${described ? html` aria-describedby="${described}"` : ''}>${opts.after ?? ''}</div>${hint}</div>`
  }
}

// Each option is also a property: el.appName = 'Acme'.
for (const k of optionNames) {
  Object.defineProperty(TensileElement.prototype, k, {
    configurable: true,
    get(this: TensileElement) {
      return this.options[k]
    },
    set(this: TensileElement, v: unknown) {
      this._props[k] = v
      this.update()
    },
  })
}

/** A same-origin URL to go to, or undefined for anything else. */
export function sameOrigin(url: string | null): string | undefined {
  if (!url) return undefined
  try {
    const u = new URL(url, location.href)
    return u.origin === location.origin ? u.href : undefined
  } catch {
    return undefined
  }
}

/** Glyphs, drawn in currentColor. */
export const glyph = {
  key: new Html('<svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="8" cy="12" r="4" fill="none" stroke="currentColor" stroke-width="2"/><path d="M12 12h9M18 12v3M21 12v2" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"/></svg>'),
  // An agent is a program that acts for the person: a prompt on a tile,
  // in the same shape as the person's tile, in the agents' violet.
  agent: new Html('<svg class="gl agent" viewBox="0 0 24 24" aria-hidden="true"><rect width="24" height="24" rx="7" fill="var(--violet-t)"/><path d="M7.5 9l3 3-3 3M12.5 15.5h4" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"/></svg>'),
  laptop: new Html('<svg class="gl" viewBox="0 0 24 24" aria-hidden="true"><rect x="4" y="5" width="16" height="11" rx="1.5" fill="none" stroke="currentColor" stroke-width="1.8"/><path d="M2 19h20" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"/></svg>'),
  phone: new Html('<svg class="gl" viewBox="0 0 24 24" aria-hidden="true"><rect x="7" y="2.5" width="10" height="19" rx="2.2" fill="none" stroke="currentColor" stroke-width="1.8"/><path d="M11 18.5h2" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"/></svg>'),
  token: new Html('<svg class="gl" viewBox="0 0 24 24" aria-hidden="true"><circle cx="8" cy="12" r="4" fill="none" stroke="currentColor" stroke-width="1.8"/><path d="M12 12h9M18 12v3" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"/></svg>'),
  app: new Html('<svg class="gl" viewBox="0 0 24 24" aria-hidden="true"><rect x="4" y="4" width="16" height="16" rx="4" fill="none" stroke="currentColor" stroke-width="1.8"/><path d="M9 12h6M12 9v6" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"/></svg>'),
  you: new Html('<svg class="gl" viewBox="0 0 24 24" aria-hidden="true"><rect width="24" height="24" rx="7" fill="var(--chip)"/><circle cx="12" cy="10" r="3.6" fill="var(--soft)"/><path d="M5.5 20.5c1.2-3.4 3.6-5 6.5-5s5.3 1.6 6.5 5" fill="var(--soft)"/></svg>'),
}

export { fill }
