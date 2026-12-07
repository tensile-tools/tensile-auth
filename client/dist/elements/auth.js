// The sign-in, sign-up, and step-up elements.
import { glyph, html, sameOrigin, TensileElement } from "./base.js";
import { carryReturnTo, returnToHere } from "./returnto.js";
const hasPasskey = (o) => o.methods !== 'password';
const hasPassword = (o) => o.methods !== 'passkey';
const passkeyFirst = (o) => o.methods === 'passkey' || (o.methods === 'both' && o.first === 'passkey');
/**
 * `<tensile-sign-in>`: "Sign in with passkey", then "or", then email and
 * password, as `methods` and `first` order them. It asks for a code from
 * an authenticator app, or a recovery code, when the account needs one.
 * After sign-in it goes to the page's `return_to` path when the URL
 * has a safe one (a relative path on this origin), and otherwise to
 * `redirect`. The link to `sign-up-href` carries `return_to` on.
 *
 * Events: `signed-in` (cancelable: cancel it to stay on the page instead
 * of following `redirect`), `problem`.
 */
export class SignIn extends TensileElement {
    static attrs = ['redirect', 'sign-up-href'];
    autofillStarted = false;
    waiting;
    async load() {
        const o = this.options;
        if (this.autofillStarted || !o.autofill || !hasPasskey(o) || !hasPassword(o))
            return;
        // A hidden element, such as one inside a signed-out panel that the
        // page hides while the person is signed in, has no field for the
        // browser to fill. Asking anyway signs the person in again in the
        // background on each page load, and runs into the sign-in rate limit.
        if (!this.hasBox())
            return this.whenShown();
        this.autofillStarted = true;
        const r = await this.client.autofill();
        if (r.outcome === 'ok')
            this.signedIn(r);
    }
    disconnectedCallback() {
        this.waiting?.disconnect();
        this.waiting = undefined;
        super.disconnectedCallback();
    }
    /** Whether the element has a box: false inside a hidden or `display: none` ancestor. */
    hasBox() {
        return this.getClientRects().length > 0;
    }
    /** Starts autofill once the element is shown, for example when the page unhides it. */
    whenShown() {
        if (this.waiting || typeof ResizeObserver === 'undefined')
            return;
        this.waiting = new ResizeObserver(() => {
            if (!this.hasBox())
                return;
            this.waiting?.disconnect();
            this.waiting = undefined;
            void this.load();
        });
        this.waiting.observe(this);
    }
    body(o) {
        const custom = o.headlineText.trim();
        const head = this.state === 'code' || this.state === 'recovery'
            ? this.heading(o, this.r('signIn.code.headline'), this.t('signIn.code.title'))
            : this.heading(o, custom ? html `${custom}` : this.r('signIn.headline'), custom || this.t('signIn.title'));
        return html `${head}${this.ways(o)}`;
    }
    ways(o) {
        const email = this.values.email ?? '';
        switch (this.state) {
            case 'done':
                return this.done(this.t('signIn.doneChip'), 'green', this.t('signIn.done'));
            case 'pw':
                return html `<form class="body" data-do="password" novalidate>
<p class="as"><span>${email}</span><button class="lnk" type="button" part="link" data-do="change" data-key="change">${this.t('signIn.change')}</button></p>
<input class="vh" type="email" name="email" autocomplete="username" value="${email}" tabindex="-1" aria-hidden="true">
${this.field('password', this.t('signIn.passwordLabel'), html `type="password" autocomplete="current-password" required data-autofocus`, { invalid: true })}
${this.err()}
<div class="acts"><button class="btn fill" part="button button-primary" data-key="submit">${this.t('signIn.submit')}</button>
<button class="lnk" type="button" part="link" data-do="forgot" data-key="forgot">${this.t('signIn.forgot')}</button></div></form>`;
            case 'code':
                return html `<form class="body" data-do="code" novalidate>
${this.field('code', this.t('code.label'), html `class="code" inputmode="numeric" autocomplete="one-time-code" maxlength="6" placeholder="${this.t('code.placeholder')}" required data-autofocus`, { invalid: true })}
${this.err()}
<div class="acts"><button class="btn fill" part="button button-primary">${this.t('continue')}</button>
<button class="lnk" type="button" part="link" data-do="use-recovery">${this.t('signIn.recovery')}</button></div></form>`;
            case 'recovery':
                return html `<form class="body" data-do="recovery" novalidate>
${this.field('recovery', this.t('signIn.recoveryLabel'), html `class="code" autocomplete="off" autocapitalize="characters" spellcheck="false" required data-autofocus`, { invalid: true })}
${this.err()}
<div class="acts"><button class="btn fill" part="button button-primary">${this.t('continue')}</button>
<button class="lnk" type="button" part="link" data-do="use-code">${this.t('signIn.useCode')}</button></div></form>`;
        }
        const pk = (kind) => html `<div class="acts"><button class="btn ${kind}" type="button" part="button${kind === 'fill' ? ' button-primary' : ''}" data-do="passkey" data-key="passkey">${o.passkeyLabel.trim() || this.t('signIn.passkey')}</button></div>`;
        const af = o.autofill && hasPasskey(o);
        const pw = (kind) => html `<form class="stack" data-do="email" novalidate>
${this.field('email', this.t('signIn.emailLabel'), html `type="email" autocomplete="${af ? 'username webauthn' : 'username'}" placeholder="${this.t('signIn.emailPlaceholder')}" required`, {
            invalid: true,
            after: af ? html `<span class="afk" title="${this.t('signIn.autofillHint')}">${glyph.key}</span>` : undefined,
        })}
<button class="btn ${kind}" part="button${kind === 'fill' ? ' button-primary' : ''}" data-key="email">${o.passwordLabel.trim() || this.t('signIn.email')}</button></form>`;
        const or = html `<p class="or" part="divider"><span>${this.t('or')}</span></p>`;
        let methods;
        if (o.methods === 'passkey')
            methods = pk('fill');
        else if (o.methods === 'password')
            methods = pw('fill');
        else if (passkeyFirst(o))
            methods = html `${pk('fill')}${or}${pw('plain')}`;
        else
            methods = html `${pw('fill')}${or}${pk('plain')}`;
        const signUp = sameOrigin(this.getAttribute('sign-up-href'));
        return html `<div class="body">${methods}${this.err()}${signUp ? html `<a class="lnk" part="link" href="${carryReturnTo(signUp)}">${this.t('signIn.signUp')}</a>` : ''}</div>`;
    }
    async act(name) {
        const email = (this.values.email ?? '').trim();
        switch (name) {
            case 'passkey': return this.settle(await this.client.enter());
            case 'email':
                if (!email)
                    return this.fail(this.t('signIn.emailMissing'));
                return this.go('pw');
            case 'change': return this.go('start');
            case 'password':
                return this.settle(await this.client.signInWithPassword({ email, password: this.values.password ?? '' }));
            case 'forgot': {
                const r = await this.client.forgotPassword(email);
                if (r.outcome !== 'ok')
                    return this.failWith(r);
                this.error = '';
                this.notice = this.t('signIn.forgotSent', { email });
                this.emit('reset-requested', { email });
                return this.update();
            }
            case 'code': {
                const code = (this.values.code ?? '').replace(/\s/g, '');
                if (!/^\d{6}$/.test(code))
                    return this.fail(this.t('code.bad'));
                return this.settle(await this.client.verifyTOTP(code));
            }
            case 'recovery': return this.settle(await this.client.signInWithRecoveryCode((this.values.recovery ?? '').trim()));
            case 'use-recovery': return this.go('recovery');
            case 'use-code': return this.go('code');
        }
    }
    settle(r) {
        if (r.outcome === 'ok')
            return this.signedIn(r);
        if (r.outcome === 'needs_factor') {
            this.emit('needs-factor', { needs: r.needs });
            return this.go(r.needs.includes('totp') ? 'code' : 'recovery');
        }
        this.failWith(r);
    }
    signedIn(r) {
        if (!this.emit('signed-in', r.data, true))
            return;
        const to = returnToHere() ?? sameOrigin(this.getAttribute('redirect'));
        if (to) {
            location.assign(to);
            return;
        }
        this.go('done');
    }
}
/**
 * `<tensile-sign-up>`: an email address, then a passkey or a password, in
 * the order `methods` and `first` set. A password sign-up ends with "Check
 * your email": the account exists once the person follows the link.
 *
 * Events: `signed-up` (cancelable, as `signed-in` is), `problem`.
 */
export class SignUp extends TensileElement {
    static attrs = ['redirect', 'sign-in-href'];
    body(o) {
        const head = this.heading(o, this.r('signUp.headline'), this.t('signUp.title'));
        if (this.state === 'done')
            return html `${head}${this.done(this.t('signUp.doneChip'), 'green', this.t('signUp.done'))}`;
        if (this.state === 'check') {
            return html `${head}${this.done(this.t('signUp.checkEmailChip'), '', this.t('signUp.checkEmail', { email: this.values.email ?? '' }))}`;
        }
        const pkMain = hasPasskey(o) && passkeyFirst(o);
        const mode = (this.state === 'alt') === pkMain ? 'password' : 'passkey';
        const main = this.state !== 'alt';
        const label = main && o.signUpLabel.trim() ? o.signUpLabel.trim() : this.t(mode === 'passkey' ? 'signUp.passkey' : 'signUp.password');
        const other = o.methods === 'both'
            ? html `<button class="lnk" type="button" part="link" data-do="switch" data-key="switch">${this.t(mode === 'passkey' ? 'signUp.usePassword' : 'signUp.usePasskey')}</button>`
            : '';
        const signIn = sameOrigin(this.getAttribute('sign-in-href'));
        return html `${head}<form class="body" data-do="${mode}" novalidate>
${this.field('email', this.t('signUp.emailLabel'), html `type="email" autocomplete="${mode === 'passkey' ? 'username' : 'email'}" placeholder="${this.t('signIn.emailPlaceholder')}" required data-autofocus`, { invalid: !this.values.email })}
${mode === 'password' ? this.field('password', this.t('signUp.passwordLabel'), html `type="password" autocomplete="new-password" minlength="15" required`, { hint: this.t('signUp.passwordHint'), invalid: !!this.values.email }) : ''}
${this.err()}
<div class="acts"><button class="btn fill" part="button button-primary" data-key="submit">${label}</button>${other}
${signIn ? html `<a class="lnk" part="link" href="${carryReturnTo(signIn)}">${this.t('signUp.signIn')}</a>` : ''}</div></form>`;
    }
    async act(name) {
        const email = (this.values.email ?? '').trim();
        if (name === 'switch')
            return this.go(this.state === 'alt' ? 'start' : 'alt');
        if (!email)
            return this.fail(this.t('signIn.emailMissing'));
        if (name === 'passkey') {
            const r = await this.client.signUp({ name: email });
            if (r.outcome !== 'ok')
                return this.failWith(r);
            if (!this.emit('signed-up', { method: 'passkey', data: r.data }, true))
                return;
            const to = returnToHere() ?? sameOrigin(this.getAttribute('redirect'));
            if (to)
                return location.assign(to);
            return this.go('done');
        }
        if (name === 'password') {
            const r = await this.client.signUpWithPassword({ email, password: this.values.password ?? '' });
            if (r.outcome !== 'ok')
                return this.failWith(r);
            this.emit('signed-up', { method: 'password', confirmed: false });
            this.go('check');
        }
    }
}
/**
 * `<tensile-step-up>`: "Confirm it's you" before a sensitive action. Set
 * `subject` (for example "Ravi Patel"), `action` (for example "to
 * remove"), and `detail` to name the action, and `purpose` and `resource`
 * to step up for that purpose only.
 *
 * Events: `stepped-up`, `cancelled`, `problem`.
 */
export class StepUp extends TensileElement {
    static attrs = ['subject', 'action', 'detail', 'purpose', 'resource'];
    body(o) {
        const subject = this.getAttribute('subject') ?? '';
        const sentence = subject
            ? this.r('stepUp.headline', { subject, action: this.getAttribute('action') ?? '' })
            : this.r('stepUp.headlinePlain');
        const head = this.heading(o, sentence, this.t('stepUp.title'), subject ? html `${this.getAttribute('action') ?? ''} <b>${subject}</b>` : undefined);
        if (this.state === 'done')
            return html `${head}${this.done(this.t('stepUp.doneChip'), 'green', this.t('stepUp.done'))}`;
        if (this.state === 'cancelled') {
            return html `${head}${this.done(this.t('stepUp.cancelledChip'), '', this.t('stepUp.cancelled'), { label: this.t('showAgain'), action: 'again' })}`;
        }
        const detail = this.getAttribute('detail');
        const who = subject ? html `<div class="subject">${glyph.you}<span class="nm"><b>${subject}</b>${detail ? html `<small>${detail}</small>` : ''}</span></div>` : '';
        const pk = hasPasskey(o);
        return html `${head}<form class="body" data-do="${pk ? 'passkey' : 'password'}" novalidate>${who}
${pk ? '' : this.field('password', this.t('stepUp.passwordLabel'), html `type="password" autocomplete="current-password" required`, { invalid: true })}
${this.err()}
<div class="acts"><button class="btn fill" part="button button-primary" data-key="confirm">${this.t(pk ? 'stepUp.passkey' : 'stepUp.password')}</button>
<button class="btn plain" type="button" part="button" data-do="cancel" data-key="cancel">${this.t('cancel')}</button></div></form>`;
    }
    async act(name) {
        if (name === 'cancel') {
            this.emit('cancelled');
            return this.go('cancelled');
        }
        if (name === 'again')
            return this.go('start');
        const purpose = this.getAttribute('purpose');
        const r = name === 'passkey'
            ? await this.client.stepUp(purpose ? { for: { name: purpose, resource: this.getAttribute('resource') ?? undefined } } : {})
            : await this.client.stepUpWithPassword(this.values.password ?? '');
        if (r.outcome !== 'ok')
            return this.failWith(r);
        this.emit('stepped-up', r.data);
        this.go('done');
    }
}
