// The approval elements: one agent's request, and the person's inbox of
// requests.

import type { ApprovalView } from '../client.ts'
import { html, type Html, TensileElement } from './base.ts'
import type { Options } from './config.ts'
import { amount, asAction, clock } from './format.ts'

/** The agent's name, in the violet that marks agents. */
function agentToken(a: ApprovalView, fallback: string): Html {
  return html`<span class="agent">${a.agent?.name || fallback}</span>`
}

/**
 * `<tensile-approval approval-id="apr_…">`: what an agent asks to do, and
 * Approve, which runs a passkey ceremony whose signature covers the exact
 * action, or Decline. An action whose params hold `amount` (a decimal),
 * `currency` (ISO 4217, default USD), `payee`, and `for` shows as a
 * payment, with the amount large.
 *
 * Signed out, it says "Sign in to review this request" and offers a
 * passkey sign-in, then shows the request. With `sign-in-href`, it also
 * links to that sign-in page, with this page as `return_to`.
 *
 * Events: `approved`, `declined`, `problem`.
 */
export class Approval extends TensileElement {
  protected override followsSession = true
  static override attrs = ['approval-id', 'sign-in-href']
  private item: ApprovalView | undefined
  private decidedAt = ''

  /** The approval to show, instead of loading `approval-id`. */
  get approval(): ApprovalView | undefined {
    return this.item
  }

  set approval(a: ApprovalView | undefined) {
    this.item = a
    this.state = a ? (a.state === 'pending' ? 'ask' : a.state) : 'start'
    this.update()
  }

  protected override on(o: Options): boolean {
    return o.agents
  }

  protected override async load(): Promise<void> {
    const id = this.getAttribute('approval-id')
    if (!id) return
    this.state = 'start'
    this.update()
    const g = this.generation
    const r = await this.client.approval(id)
    if (this.stale(g)) return
    if (r.outcome === 'problem' && r.problem.status === 401) {
      this.item = undefined
      this.state = 'signin'
      return this.update()
    }
    if (r.outcome !== 'ok') {
      this.state = 'gone'
      this.error = r.outcome === 'problem' && r.problem.status === 404 ? '' : this.explain(r)
      return this.update()
    }
    this.approval = r.data
  }

  private sized: ResizeObserver | undefined

  protected override rendered(): void {
    this.fit()
    // The display font can arrive after the first render, and the frame
    // can change width: fit the amount again then.
    if (!this.sized && typeof ResizeObserver !== 'undefined') {
      this.sized = new ResizeObserver(() => this.fit())
      this.sized.observe(this)
      void document.fonts?.ready.then(() => this.fit())
    }
  }

  /** Shrinks the amount until it fits its line. */
  private fit(): void {
    const el = this.root.querySelector<HTMLElement>('.amt')
    if (!el) return
    el.style.fontSize = ''
    let size = parseFloat(getComputedStyle(el).fontSize)
    while (el.scrollWidth > el.clientWidth + 1 && size > 20) {
      size -= 2
      el.style.fontSize = size + 'px'
    }
  }

  override disconnectedCallback(): void {
    super.disconnectedCallback()
    this.sized?.disconnect()
    this.sized = undefined
  }

  protected override body(o: Options): Html {
    const a = this.item
    if (!a && this.state === 'signin') return this.signedOutBody(o)
    if (!a && this.state === 'gone') return html`${this.heading(o, this.r('approval.goneHeadline'), this.t('approval.goneTitle'))}${this.gone()}`
    if (!a) return this.loadingBody(o, this.t('approval.loading'))
    const who = agentToken(a, this.t('anAgent'))
    const name = a.agent?.name || this.t('anAgent')
    const p = a.action.params ?? {}
    const money = amount(p.amount, p.currency || 'USD')
    let sentence: Html
    if (money) {
      sentence = html`<span class="l">${this.r('approval.pay', { agent: who })}</span><span class="amt"><span class="vh">${money.text}</span><span class="cur" aria-hidden="true">${money.sign}</span><span aria-hidden="true">${money.number}</span></span>${p.payee ? html`<span class="l">${this.r('approval.payee', { payee: p.payee, for: p.for ? this.t('approval.payFor', { for: p.for }) : '' })}</span>` : ''}`
    } else {
      sentence = this.r('approval.headline', { agent: who, action: asAction(a.action.summary) })
    }
    const head = this.heading(o, sentence, this.t('approval.title', { agent: name }), a.action.summary)
    switch (this.state) {
      case 'approved':
        return html`${head}${this.done(this.t('approval.approvedChip'), 'green', this.t('approval.approved', { time: this.decidedAt || clock(new Date()), agent: name }))}`
      case 'denied':
      case 'declined':
        return html`${head}${this.done(this.t('approval.declinedChip'), 'orange', this.t('approval.declined', { agent: name }))}`
      case 'gone':
        return html`${head}${this.gone()}`
    }
    return html`${head}<div class="body">
${money || o.headline === 'title' ? html`<p class="fine">${this.t('approval.signed', { summary: a.action.summary })}</p>` : ''}
<p class="cap">${this.t('approval.fine', { time: clock(a.expiresAt) })}</p>
${this.err()}
<div class="acts"><button class="btn fill" type="button" part="button button-primary" data-do="approve" data-key="approve">${this.t('approval.approve')}</button>
<button class="btn plain" type="button" part="button" data-do="decline" data-key="decline">${this.t('approval.decline')}</button></div></div>`
  }

  protected override forget(): void {
    this.item = undefined
    this.decidedAt = ''
  }

  /** The signed-out state: sign in, then the request shows. */
  protected override signedOutBody(o: Options): Html {
    return html`${this.heading(o, this.r('approval.signIn'), this.t('approval.signInTitle'))}${this.signInActions(o, this.t('approval.signInFine'))}`
  }

  private gone(): Html {
    return html`${this.done(this.t('approval.goneChip'), '', this.t('approval.gone'))}${this.err()}`
  }

  protected override async act(name: string): Promise<void> {
    const a = this.item
    if (!a) return
    if (name === 'approve') {
      const r = await this.client.approve(a.id)
      if (r.outcome !== 'ok') {
        if (r.outcome === 'problem' && r.problem.status === 404) return this.go('gone')
        return this.failWith(r)
      }
      this.decidedAt = clock(new Date())
      this.emit('approved', { id: a.id, action: a.action, agent: a.agent })
      return this.go('approved')
    }
    if (name === 'decline') {
      const r = await this.client.deny(a.id)
      if (r.outcome !== 'ok') {
        if (r.outcome === 'problem' && r.problem.status === 404) return this.go('gone')
        return this.failWith(r)
      }
      this.emit('declined', { id: a.id, action: a.action, agent: a.agent })
      this.go('declined')
    }
  }
}

/**
 * `<tensile-approvals>`: the person's inbox of requests from their agents,
 * newest first, each with Approve and Decline. It checks for new requests
 * every `refresh` seconds (default 15; 0 turns it off) while the page is
 * visible.
 *
 * Events: `approved`, `declined`, `problem`, and `change` when the list
 * changes, with the pending requests as its detail.
 */
export class Approvals extends TensileElement {
  protected override followsSession = true
  static override attrs = ['refresh']
  protected override wide = true
  private items: ApprovalView[] | undefined
  private timer: ReturnType<typeof setInterval> | undefined

  protected override on(o: Options): boolean {
    return o.agents
  }

  override connectedCallback(): void {
    super.connectedCallback()
    const every = Number(this.getAttribute('refresh') ?? 15)
    if (every > 0 && !this.timer) {
      this.timer = setInterval(() => {
        if (document.visibilityState === 'visible' && !this.busy && !this.signedOut && this.on(this.options)) void this.load()
      }, every * 1000)
    }
  }

  override disconnectedCallback(): void {
    super.disconnectedCallback()
    clearInterval(this.timer)
    this.timer = undefined
  }

  protected override forget(): void {
    this.items = undefined
  }

  protected override async load(): Promise<void> {
    const g = this.generation
    const r = await this.client.approvals()
    if (this.stale(g)) return
    if (r.outcome !== 'ok') {
      this.error = this.explain(r)
      return this.update()
    }
    const before = this.items?.map(a => a.id).join()
    const hadError = this.error !== ''
    this.items = r.data
    this.error = ''
    if (before !== r.data.map(a => a.id).join()) {
      this.emit('change', r.data)
      this.update()
    } else if (hadError) {
      this.update()
    }
  }

  protected override body(o: Options): Html {
    const items = this.items
    if (!items) return this.loadingBody(o, this.t('approvals.title'))
    const n = items.length
    const key = n === 0 ? 'approvals.none' : n === 1 ? 'approvals.one' : 'approvals.many'
    const head = this.heading(o, this.r(key, { count: html`<span class="num">${n}</span>` }), this.t('approvals.title'), this.t(key, { count: n }))
    const rows = items.map(a => {
      const name = a.agent?.name || this.t('anAgent')
      return html`<li class="req" part="row"><div><p class="what">${this.r('approvals.item', { agent: html`<b>${name}</b>`, action: asAction(a.action.summary) })}</p>
<small class="cap">${this.t('approvals.expires', { time: clock(a.expiresAt) })}</small></div>
<div class="two"><button class="btn fill sm" type="button" part="button button-primary" data-do="approve" data-id="${a.id}" data-key="a-${a.id}" aria-label="${this.t('approvals.approveLabel', { summary: a.action.summary })}">${this.t('approval.approve')}</button>
<button class="btn plain sm" type="button" part="button" data-do="decline" data-id="${a.id}" data-key="d-${a.id}" aria-label="${this.t('approvals.declineLabel', { summary: a.action.summary })}">${this.t('approval.decline')}</button></div></li>`
    })
    return html`${head}${this.err()}${n ? html`<ul class="inbox">${rows}</ul>` : ''}`
  }

  protected override async act(name: string, from: HTMLElement): Promise<void> {
    const a = this.items?.find(x => x.id === from.dataset.id)
    if (!a) return
    const r = name === 'approve' ? await this.client.approve(a.id) : await this.client.deny(a.id)
    if (r.outcome !== 'ok' && !(r.outcome === 'problem' && r.problem.status === 404)) return this.failWith(r)
    this.items = (this.items ?? []).filter(x => x.id !== a.id)
    if (r.outcome === 'ok') {
      const event = name === 'approve' ? 'approved' : 'declined'
      this.emit(event, { id: a.id, action: a.action, agent: a.agent })
      this.announce(`${this.t(name === 'approve' ? 'approval.approvedChip' : 'approval.declinedChip')}: ${a.action.summary}`)
    }
    this.emit('change', this.items)
    this.go(this.state)
  }
}
