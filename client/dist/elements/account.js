// The account elements: sessions and connected agents, "That wasn't me",
// and activity.
import { glyph, html, TensileElement } from "./base.js";
import { asAction, clock, lastUsed, when } from "./format.js";
/**
 * `<tensile-sessions>`: where the person is signed in, the agents under
 * each device, Revoke on each, and "Sign out other devices". Turning
 * `agents` off hides the agents.
 *
 * Events: `revoked` with `{id, kind}`, `signed-out-others` with
 * `{revoked}`, `problem`.
 */
export class Sessions extends TensileElement {
    followsSession = true;
    wide = true;
    data;
    gone = new Set();
    othersOut = false;
    on(o) {
        return o.sessions;
    }
    forget() {
        this.data = undefined;
        this.gone.clear();
        this.othersOut = false;
    }
    async load() {
        const g = this.generation;
        const r = await this.client.sessions();
        if (this.stale(g))
            return;
        if (r.outcome !== 'ok') {
            this.error = this.explain(r);
            return this.update();
        }
        this.data = r.data;
        this.gone.clear();
        this.othersOut = false;
        this.error = '';
        this.update();
    }
    name(s) {
        switch (s.kind) {
            case 'agent': return s.agent?.name || this.t('anAgent');
            case 'token': return this.t('sessions.token', { name: s.name ?? '' });
            case 'app': return this.t('sessions.app', { name: s.client ?? s.name ?? '' });
        }
        return s.device || this.t('sessions.browser');
    }
    mark(s) {
        if (s.kind === 'agent')
            return glyph.agent;
        if (s.kind === 'token')
            return glyph.token;
        if (s.kind === 'app')
            return glyph.app;
        return /iPhone|Android|iPad|Mobile/i.test(`${s.device} ${s.userAgent}`) ? glyph.phone : glyph.laptop;
    }
    node(s, o, depth, now) {
        if (depth > 0 && !o.agents)
            return '';
        const out = this.gone.has(s.id);
        const here = s.id === this.data?.current;
        const used = lastUsed(s.lastSeenAt || s.createdAt, now);
        const name = this.name(s);
        const kids = s.children.length && o.agents ? html `<ul>${s.children.map(c => this.node(c, o, depth + 1, now))}</ul>` : '';
        const action = here
            ? html `<span class="chip" part="chip">${this.t('sessions.thisDevice')}</span>`
            : html `<button class="rv" type="button" part="link" data-do="revoke" data-id="${s.id}" data-key="r-${s.id}" aria-label="${this.t(out ? 'sessions.revokedLabel' : 'sessions.revokeLabel', { name })}"${out ? html ` aria-disabled="true"` : ''}>${this.t(out ? 'sessions.revoked' : 'sessions.revoke')}</button>`;
        return html `<li class="node ${depth ? 'ag' : 'dev'}${out ? ' revoked' : ''}" part="row"><div class="row">${this.mark(s)}<span class="nm"><b>${name}</b><small>${this.t(used.key, used.vars)}</small></span>${action}</div>${kids}</li>`;
    }
    body(o) {
        if (!this.data)
            return this.loadingBody(o, this.t('sessions.title'));
        const live = (s) => !this.gone.has(s.id);
        const roots = this.data.items.filter(live);
        let agents = 0;
        const count = (ns) => ns.forEach(n => { if (n.kind === 'agent' && live(n))
            agents++; count(n.children.filter(live)); });
        count(roots);
        // Apps and tokens are rows too, but only sign-ins count as devices.
        const deviceCount = roots.filter(s => s.kind === 'device').length;
        const devices = this.t(deviceCount === 1 ? 'sessions.deviceOne' : 'sessions.deviceMany', { count: deviceCount });
        const agentText = o.agents && agents ? this.t(agents === 1 ? 'sessions.agentOne' : 'sessions.agentMany', { count: agents }) : '';
        const head = this.heading(o, this.r('sessions.headline', { devices: html `<span class="num">${devices}</span>`, agents: agentText }), this.t('sessions.title'), `${devices}. ${agentText}`);
        const now = new Date();
        const others = this.data.items.some(s => s.id !== this.data?.current && live(s));
        return html `${head}<ul class="tree">${this.data.items.map(s => this.node(s, o, 0, now))}</ul>${this.err()}
<div class="acts"><button class="btn plain" type="button" part="button" data-do="others" data-key="others"${this.othersOut || !others ? html ` aria-disabled="true"` : ''}>${this.t(this.othersOut ? 'sessions.signedOutOthers' : 'sessions.signOutOthers')}</button></div>`;
    }
    async act(name, from) {
        if (name === 'revoke') {
            const id = from.dataset.id;
            const r = await this.client.revokeSession(id);
            if (r.outcome !== 'ok')
                return this.failWith(r);
            const find = (ns) => {
                for (const n of ns)
                    if (n.id === id)
                        return n;
                    else {
                        const f = find(n.children);
                        if (f)
                            return f;
                    }
                return undefined;
            };
            const s = find(this.data?.items ?? []);
            const mark = (n) => { this.gone.add(n.id); n.children.forEach(mark); };
            if (s)
                mark(s);
            this.error = '';
            this.update();
            if (s)
                this.announce(`${this.t('sessions.revoked')}: ${this.name(s)}`);
            this.emit('revoked', { id, kind: s?.kind });
            return;
        }
        if (name === 'others') {
            const r = await this.client.signOutOthers();
            if (r.outcome !== 'ok')
                return this.failWith(r);
            for (const s of this.data?.items ?? []) {
                const mark = (n) => { this.gone.add(n.id); n.children.forEach(mark); };
                if (s.id !== this.data?.current)
                    mark(s);
            }
            this.othersOut = true;
            this.error = '';
            this.update();
            this.announce(this.t('sessions.signedOutOthers'));
            this.emit('signed-out-others', r.data);
        }
    }
}
/**
 * `<tensile-wasnt-me>`: shows the latest sign-in with a recovery code that
 * the person can still undo, and renders nothing when there is none.
 * "That wasn't me" signs that session out and reverses what it changed.
 *
 * Events: `undone` with what was undone, `kept`, `new-codes` when the
 * person asks for new recovery codes, `problem`.
 */
export class WasntMe extends TensileElement {
    followsSession = true;
    item;
    result;
    on(o) {
        return o.recoveryCodes && (this.item !== undefined || this.state !== 'start');
    }
    forget() {
        this.item = undefined;
        this.result = undefined;
    }
    async load() {
        const g = this.generation;
        const r = await this.client.recoverySignIns();
        if (this.stale(g))
            return;
        if (r.outcome !== 'ok')
            return;
        this.item = r.data[0];
        this.update();
    }
    connectedCallback() {
        super.connectedCallback();
        setTimeout(() => { if (this.isConnected && this.options.recoveryCodes && !this.item)
            void this.load(); });
    }
    reload() {
        if (this.isConnected && this.options.recoveryCodes)
            void this.load();
    }
    body(o) {
        const head = this.heading(o, this.r('wasntMe.headline'), this.t('wasntMe.title'), this.t('wasntMe.lead'));
        const it = this.item;
        if (this.state === 'undone') {
            const r = this.result ?? {};
            const lines = [];
            if (Number(r.sessions))
                lines.push(this.t(Number(r.sessions) === 1 ? 'undone.session' : 'undone.sessions', { count: Number(r.sessions) }));
            if (Number(r.agents))
                lines.push(this.t(Number(r.agents) === 1 ? 'undone.agent' : 'undone.agents', { count: Number(r.agents) }));
            if (Number(r.passkeys))
                lines.push(this.t(Number(r.passkeys) === 1 ? 'undone.passkey' : 'undone.passkeys', { count: Number(r.passkeys) }));
            if (r.totp)
                lines.push(this.t('undone.totp'));
            if (r.password)
                lines.push(this.t('undone.password'));
            if (r.email)
                lines.push(this.t('undone.email'));
            lines.push(this.t('undone.codes'));
            return html `${head}<div class="done"><span class="chip green" part="chip">${this.t('wasntMe.undoneChip')}</span><ul class="since ok">${lines.map(l => html `<li>${l}</li>`)}</ul>
<button class="btn plain" type="button" part="button" data-do="codes" data-autofocus>${this.t('wasntMe.newCodes')}</button></div>`;
        }
        if (this.state === 'kept')
            return html `${head}${this.done(this.t('wasntMe.keptChip'), '', this.t('wasntMe.kept'))}`;
        if (!it)
            return html ``;
        const at = when(it.at, new Date());
        const changes = it.changes.map(k => this.t(`change.${k}`) === `change.${k}` ? this.t('change.other', { kind: k }) : this.t(`change.${k}`));
        changes.push(this.t('wasntMe.hold', { time: clock(it.undoBy) }));
        return html `${head}<div class="body"><div class="subject"><span class="nm"><b>${it.device || this.t('wasntMe.device')}</b><small>${this.t(at.key, at.vars)}</small></span></div>
<ul class="since">${changes.map(c => html `<li>${c}</li>`)}</ul>${this.err()}
<div class="acts"><button class="btn fill" type="button" part="button button-primary" data-do="undo">${this.t('wasntMe.undo')}</button>
<button class="btn plain" type="button" part="button" data-do="keep">${this.t('wasntMe.keep')}</button></div></div>`;
    }
    async act(name) {
        const it = this.item;
        if (name === 'codes') {
            this.emit('new-codes');
            return;
        }
        if (!it)
            return;
        if (name === 'keep') {
            this.emit('kept', { session: it.session });
            return this.go('kept');
        }
        const g = this.generation;
        const r = await this.client.undoRecovery(it.session);
        if (this.stale(g))
            return;
        if (r.outcome !== 'ok')
            return this.failWith(r);
        this.result = r.data;
        this.emit('undone', r.data);
        this.go('undone');
    }
}
/**
 * `<tensile-activity>`: the person's audit log, newest first, and whether
 * every entry still matches its seal in the hash chain.
 *
 * Events: `checked` with the chain state, `problem`.
 */
export class ActivityLog extends TensileElement {
    followsSession = true;
    wide = true;
    data;
    more = false;
    on(o) {
        return o.activity;
    }
    forget() {
        this.data = undefined;
        this.more = false;
    }
    async load() {
        const g = this.generation;
        const r = await this.client.activity();
        if (this.stale(g))
            return;
        if (r.outcome !== 'ok') {
            this.error = this.explain(r);
            return this.update();
        }
        this.data = r.data;
        this.more = r.data.items.length >= 50;
        this.error = '';
        this.update();
        this.emit('checked', r.data.chain);
    }
    sentence(e) {
        const agentName = e.agent?.name || this.t('anAgent');
        const agent = html `<b class="agent">${agentName}</b>`;
        const who = e.byAgent ? agent : html `<b>${this.t('you')}</b>`;
        const key = `event.${e.kind}`;
        const tpl = this.tpl(key) === key ? this.tpl('event.other') : this.tpl(key);
        return this.rt(tpl, { who, agent, summary: e.summary ?? '', action: e.summary ? asAction(e.summary) : '', kind: e.kind.replace(/_/g, ' ') });
    }
    body(o) {
        const d = this.data;
        if (!d)
            return this.loadingBody(o, this.t('activity.title'));
        const c = d.chain;
        const n = d.items.length;
        const one = c.total === 1;
        let key = 'activity.unknown';
        if (n === 0)
            key = 'activity.empty';
        else if (c.state === 'tampered')
            key = 'activity.tampered';
        else if (c.state === 'unavailable')
            key = 'activity.unavailable';
        else if (c.state === 'verified' && c.sealed === c.total)
            key = one ? 'activity.verifiedOne' : 'activity.verified';
        else if (c.state === 'verified' && c.sealed === 0)
            key = one ? 'activity.sealingOne' : 'activity.sealing';
        else if (c.state === 'verified')
            key = 'activity.partly';
        const vars = { count: html `<span class="num">${c.total}</span>`, sealed: html `<span class="num">${c.sealed}</span>` };
        const head = this.heading(o, this.r(key, vars), this.t('activity.title'), this.t(key, { count: c.total, sealed: c.sealed }));
        const notes = [];
        if (c.verified_at && c.sealed > 0)
            notes.push(this.t('activity.verifiedAt', { time: clock(c.verified_at) }));
        if (c.last_check_failed && c.checked_at)
            notes.push(this.t('activity.failedAt', { time: clock(c.checked_at) }));
        const now = new Date();
        const rows = d.items.map(e => {
            const w = when(e.at, now);
            return html `<li class="ev" part="row"><span class="who">${e.byAgent ? glyph.agent : glyph.you}</span><p class="what">${this.sentence(e)}</p><time class="num" datetime="${e.at}" title="${new Date(e.at).toLocaleString()}">${this.t(w.key, w.vars)}</time>${e.seal ? html `<code class="seal" title="${this.t('activity.seal', { seal: e.seal })}">${e.seal.slice(0, 8)}</code>` : html `<span class="seal"></span>`}</li>`;
        });
        if (n === 0)
            return html `${head}${this.err()}`;
        return html `${head}<div class="vrow">${notes.length ? html `<span>${notes.join(' ')}</span>` : ''}<button class="lnk" type="button" part="link" data-do="check" data-key="check">${this.t('activity.checkAgain')}</button></div>${this.err()}
<ol class="log" reversed>${rows}</ol>
${this.more ? html `<div class="acts"><button class="btn plain" type="button" part="button" data-do="more" data-key="more">${this.t('activity.more')}</button></div>` : ''}`;
    }
    async act(name) {
        if (name === 'check') {
            await this.load();
            const c = this.data?.chain;
            if (c)
                this.announce(this.t(c.state === 'verified' ? 'activity.verifiedAt' : 'activity.unavailable', { time: clock(c.verified_at ?? new Date()) }));
            return;
        }
        if (name === 'more' && this.data) {
            const last = this.data.items[this.data.items.length - 1];
            const g = this.generation;
            const r = await this.client.activity({ before: last.seq });
            if (this.stale(g))
                return;
            if (r.outcome !== 'ok')
                return this.failWith(r);
            this.data.items.push(...r.data.items);
            this.data.chain.total += r.data.chain.total;
            this.data.chain.sealed += r.data.chain.sealed;
            this.more = r.data.items.length >= 50;
            this.update();
        }
    }
}
