// The setup elements: an authenticator app with recovery codes, and
// recovery codes alone.
import { html, TensileElement } from "./base.js";
import { encodeQR, qrPath } from "./qr.js";
/** Shared steps for showing, saving, and checking recovery codes. */
class CodesElement extends TensileElement {
    // The codes and the authenticator key are secrets: when the session
    // ends, they go with it.
    followsSession = true;
    codes;
    confirming = false;
    copied = false;
    forget() {
        this.codes = undefined;
        this.confirming = false;
        this.copied = false;
    }
    /** The codes step: make, show, copy, download, and type one back. */
    codesBlock() {
        if (!this.codes) {
            return html `<p class="cap">${this.t('codes.cap')}</p>${this.err()}
<button class="btn fill" type="button" part="button button-primary" data-do="make" data-key="make">${this.t('codes.make')}</button>`;
        }
        const shown = html `<pre class="codes" part="codes" tabindex="0" aria-label="${this.t('codes.title')}">${this.codes.join('\n')}</pre>
<div class="two"><button class="btn plain sm" type="button" part="button" data-do="copy" data-key="copy">${this.t(this.copied ? 'copied' : 'copy')}</button>
<button class="btn plain sm" type="button" part="button" data-do="download" data-key="download">${this.t('download')}</button></div>`;
        if (!this.confirming) {
            return html `<p class="cap">${this.t('codes.cap')}</p>${shown}${this.err()}
<button class="btn fill" type="button" part="button button-primary" data-do="saved" data-key="saved">${this.t('codes.saved')}</button>`;
        }
        return html `<form class="stack" data-do="confirm-codes" novalidate>
${this.field('typed', this.t('codes.confirmLabel'), html `class="code" autocomplete="off" autocapitalize="characters" spellcheck="false" required data-autofocus`, { invalid: true })}
${this.err()}<button class="btn fill" part="button button-primary">${this.t('codes.confirm')}</button></form>`;
    }
    /** Runs the codes actions; it returns true when it handled name. */
    async codesAct(name, from) {
        switch (name) {
            case 'make': {
                const r = await this.client.generateRecoveryCodes();
                if (r.outcome !== 'ok') {
                    this.failWith(r);
                    return true;
                }
                this.codes = r.data.codes;
                this.focusCodes();
                return true;
            }
            case 'copy':
                try {
                    await navigator.clipboard.writeText((this.codes ?? []).join('\n'));
                    this.copied = true;
                    this.update();
                    this.announce(this.t('copied'));
                }
                catch {
                    this.fail(this.t('copyFailed'));
                }
                return true;
            case 'download': {
                const a = document.createElement('a');
                a.href = URL.createObjectURL(new Blob([(this.codes ?? []).join('\n') + '\n'], { type: 'text/plain' }));
                a.download = this.t('codes.file').toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '') + '.txt';
                a.click();
                setTimeout(() => URL.revokeObjectURL(a.href), 1000);
                void from;
                return true;
            }
            case 'saved':
                this.confirming = true;
                this.go(this.state);
                return true;
        }
        return false;
    }
    focusCodes() {
        this.go(this.state);
        this.root.querySelector('.codes')?.focus();
    }
}
/**
 * `<tensile-two-step>`: the person's authenticator app. It reads the
 * app's status first. When the app is on, it says so and offers Replace
 * and Remove; when too many wrong codes locked it, it offers to set it up
 * again. Otherwise it sets the app up in three steps: save recovery
 * codes, scan the QR code, and enter a code. With `recoveryCodes` off, or
 * when it replaces an app, setup has two steps.
 *
 * Removing the app, and setting it up, need a sign-in from the last 10
 * minutes: the client confirms it's you with a passkey first when the
 * server asks.
 *
 * Events: `codes-saved`, `two-step-on`, `two-step-off`, `problem`.
 */
export class TwoStep extends CodesElement {
    uri;
    /** The app's status, or undefined until it loads. */
    status;
    /** True while setup replaces an app that was on or locked, so the codes step is skipped. */
    again = false;
    on(o) {
        return o.twoStep;
    }
    steps(o) {
        return o.recoveryCodes && !this.again ? ['codes', 'scan', 'enter'] : ['scan', 'enter'];
    }
    body(o) {
        if (!this.status)
            return this.loadingBody(o, this.t('twoStep.title'));
        switch (this.state) {
            case 'on': return this.onBody(o);
            case 'locked': return this.lockedBody(o);
            case 'remove': return this.confirmBody(o, 'remove', 'remove-confirm', this.t('twoStep.removeConfirm'));
            case 'replace': return this.confirmBody(o, 'replace', 'replace-confirm', this.t('continue'));
            case 'removed': return html `${this.heading(o, this.r('twoStep.removeHeadline'), this.t('twoStep.removeTitle'))}${this.done(this.t('twoStep.removedChip'), '', this.t('twoStep.removed'), { label: this.t('twoStep.setUp'), action: 'setup' })}`;
        }
        const steps = this.steps(o);
        const current = this.state === 'start' ? steps[0] : this.state;
        const head = this.heading(o, this.r('twoStep.headline', { steps: this.t(steps.length === 3 ? 'twoStep.three' : 'twoStep.two') }), this.t('twoStep.title'));
        if (current === 'done')
            return html `${head}${this.done(this.t('twoStep.doneChip'), 'green', this.t('twoStep.done'))}`;
        const titles = { codes: this.t('twoStep.codes'), scan: this.t('twoStep.scan'), enter: this.t('twoStep.enter') };
        const at = steps.indexOf(current);
        const items = steps.map((s, i) => html `<li class="step${s === current ? ' on' : ''}" part="step"${s === current ? html ` aria-current="step"` : ''}>
<h3 class="st"><span class="n" aria-hidden="true">${i + 1}</span><b>${titles[s]}</b>${i < at ? html `<span class="chip green">${this.t('twoStep.stepDone')}</span>` : ''}</h3>
${s === current ? html `<div class="sb">${this.stepBody(s)}</div>` : ''}</li>`);
        return html `${head}<ol class="steps">${items}</ol>`;
    }
    /** The app is on: when it was set up, and Replace and Remove. */
    onBody(o) {
        const since = this.status?.since ? this.t('twoStep.since', { date: new Date(this.status.since).toLocaleDateString(undefined, { day: 'numeric', month: 'short', year: 'numeric' }) }) : '';
        return html `${this.heading(o, this.r('twoStep.onHeadline'), this.t('twoStep.onTitle'))}<div class="body">
<p class="as" part="row"><span class="nm"><b>${this.t('twoStep.app')}</b>${since ? html `<small>${since}</small>` : ''}</span><span class="chip green" part="chip">${this.t('twoStep.onChip')}</span></p>
<p class="fine">${this.t('twoStep.onLead')}</p>${this.err()}
<div class="two"><button class="btn plain sm" type="button" part="button" data-do="replace" data-key="replace">${this.t('twoStep.replace')}</button>
<button class="btn plain sm" type="button" part="button" data-do="remove" data-key="remove">${this.t('twoStep.remove')}</button></div></div>`;
    }
    /** Too many wrong codes locked the app: set it up again, or remove it. */
    lockedBody(o) {
        return html `${this.heading(o, this.r('twoStep.lockedHeadline'), this.t('twoStep.lockedTitle'))}<div class="body">
<p class="as" part="row"><span class="nm"><b>${this.t('twoStep.app')}</b></span><span class="chip orange" part="chip">${this.t('twoStep.lockedChip')}</span></p>
<p class="fine">${this.t('twoStep.lockedLead')}</p>${this.err()}
<div class="acts"><button class="btn fill" type="button" part="button button-primary" data-do="set-up-again" data-key="set-up-again" data-autofocus>${this.t('twoStep.setUpAgain')}</button>
<button class="lnk" type="button" part="link" data-do="remove" data-key="remove">${this.t('twoStep.remove')}</button></div></div>`;
    }
    /** Asks before Remove or Replace, which turn the current app off. */
    confirmBody(o, what, action, label) {
        return html `${this.heading(o, this.r(`twoStep.${what}Headline`), this.t(`twoStep.${what}Title`))}<div class="body">
<p class="fine">${this.t(`twoStep.${what}Lead`)}</p>${this.err()}
<div class="acts"><button class="btn fill" type="button" part="button button-primary" data-do="${action}" data-key="${action}" data-autofocus>${label}</button>
<button class="lnk" type="button" part="link" data-do="cancel" data-key="cancel">${this.t('cancel')}</button></div></div>`;
    }
    stepBody(s) {
        if (s === 'codes')
            return this.codesBlock();
        if (s === 'scan') {
            if (!this.uri)
                return html `<p class="cap">${this.t('loading')}</p>${this.err()}`;
            const secret = new URL(this.uri).searchParams.get('secret') ?? '';
            let qr = '';
            try {
                const q = encodeQR(this.uri);
                qr = html `<div class="qr"><svg viewBox="0 0 ${q.size + 8} ${q.size + 8}" role="img" aria-label="${this.t('twoStep.qr')}" shape-rendering="crispEdges"><path d="${qrPath(q)}" fill="#171717"/></svg></div>`;
            }
            catch {
                qr = '';
            }
            return html `${qr}<p class="cap">${this.t('twoStep.key')} <code class="key">${secret.match(/.{1,4}/g)?.join(' ') ?? secret}</code></p>
<a class="lnk" part="link" href="${this.uri}">${this.t('twoStep.open')}</a>${this.err()}
<button class="btn fill" type="button" part="button button-primary" data-do="scanned" data-key="scanned">${this.t('continue')}</button>`;
        }
        return html `<form class="stack" data-do="turn-on" novalidate>
${this.field('code', this.t('code.label'), html `class="code" inputmode="numeric" autocomplete="one-time-code" maxlength="6" placeholder="${this.t('code.placeholder')}" required data-autofocus`, { invalid: true })}
${this.err()}<button class="btn fill" part="button button-primary">${this.t('twoStep.turnOn')}</button></form>`;
    }
    forget() {
        super.forget();
        this.uri = undefined;
        this.status = undefined;
        this.again = false;
    }
    /** The state the status calls for: on, locked, or the first setup step. */
    stateFor(s) {
        if (s.locked)
            return 'locked';
        return s.confirmed ? 'on' : 'start';
    }
    /**
     * Reads the app's status, then shows it. Setup with recovery codes off
     * starts at the scan step, without moving focus.
     */
    async load() {
        const g = this.generation;
        const r = await this.client.totpStatus();
        if (this.stale(g))
            return;
        if (r.outcome !== 'ok')
            return this.failWith(r);
        this.status = r.data;
        this.error = '';
        if (this.state === 'start' || this.state === 'on' || this.state === 'locked')
            this.state = this.stateFor(r.data);
        this.update();
        if (this.state === 'start' && !this.options.recoveryCodes)
            await this.toScan(false);
    }
    async toScan(focus = true) {
        if (focus)
            this.go('scan');
        else {
            this.state = 'scan';
            this.update();
        }
        const g = this.generation;
        const r = await this.client.enrollTOTP();
        if (this.stale(g))
            return;
        if (r.outcome !== 'ok')
            return this.failWith(r);
        this.uri = r.data.uri;
        this.update();
    }
    /** Removes the app. It returns false when the server refused, after showing why. */
    async removeApp() {
        const g = this.generation;
        const r = await this.client.removeTOTP();
        if (this.stale(g))
            return false;
        if (r.outcome !== 'ok') {
            this.failWith(r);
            return false;
        }
        this.status = r.data;
        this.emit('two-step-off');
        return true;
    }
    async act(name, from) {
        if (await this.codesAct(name, from))
            return;
        switch (name) {
            case 'replace':
            case 'remove':
                return this.go(name);
            case 'cancel':
                return this.go(this.status ? this.stateFor(this.status) : 'start');
            case 'remove-confirm':
                if (await this.removeApp())
                    this.go('removed');
                return;
            case 'replace-confirm':
                if (!(await this.removeApp()))
                    return;
                this.again = true;
                return this.toScan();
            case 'set-up-again':
                // Enrolling again replaces a locked app.
                this.again = true;
                return this.toScan();
            case 'setup':
                this.again = false;
                this.uri = undefined;
                this.go('start');
                if (!this.options.recoveryCodes)
                    await this.toScan();
                return;
            case 'confirm-codes': {
                const r = await this.client.confirmRecoveryCodes((this.values.typed ?? '').trim());
                if (r.outcome !== 'ok')
                    return this.failWith(r);
                this.emit('codes-saved');
                return this.toScan();
            }
            case 'scanned':
                return this.go('enter');
            case 'turn-on': {
                const code = (this.values.code ?? '').replace(/\s/g, '');
                if (!/^\d{6}$/.test(code))
                    return this.fail(this.t('code.bad'));
                const r = await this.client.confirmTOTP(code);
                if (r.outcome !== 'ok')
                    return this.failWith(r);
                this.status = { enrolled: true, confirmed: true, locked: false, since: new Date().toISOString() };
                this.again = false;
                this.emit('two-step-on', r.data);
                this.go('done');
            }
        }
    }
}
/**
 * `<tensile-recovery-codes>`: makes a new set of recovery codes, shows
 * them with Copy and Download, and asks for one back.
 *
 * Events: `codes-saved`, `problem`.
 */
export class RecoveryCodes extends CodesElement {
    on(o) {
        return o.recoveryCodes;
    }
    body(o) {
        const head = this.heading(o, this.r('codes.headline'), this.t('codes.title'));
        if (this.state === 'done')
            return html `${head}${this.done(this.t('codes.doneChip'), 'green', this.t('codes.done'))}`;
        return html `${head}<div class="body">${this.codesBlock()}</div>`;
    }
    async act(name, from) {
        if (await this.codesAct(name, from))
            return;
        if (name === 'confirm-codes') {
            const r = await this.client.confirmRecoveryCodes((this.values.typed ?? '').trim());
            if (r.outcome !== 'ok')
                return this.failWith(r);
            this.emit('codes-saved');
            this.go('done');
        }
    }
}
