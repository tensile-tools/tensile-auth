// The elements' styles: direction C, "Sentence". Each element adopts them
// as a constructed style sheet, which a Content-Security-Policy without
// 'unsafe-inline' still allows. Every colour, radius, and font reads a
// --tensile-* custom property first, so an app themes the elements from
// its own CSS; ::part() reaches the rest.

const dark = `
  --_ink: #f2f2f2; --_soft: #b8b8b8; --_mute: #9a9a9a; --_quiet: #8c8c8c; --_join: #7d7d7d;
  --_line: #262626; --_line-2: #333; --_paper: #0d0d0e; --_well: #161617;
  --_green: #4cd685; --_green-t: #10291a; --_orange: #ff8a4c; --_orange-t: #2e1608; --_violet: #a98bff; --_violet-t: #1f1833;
  --_chip: #232323; --_ul: #5a5a5a; color-scheme: dark;`

export const css = `
:host {
  --_ink: #171717; --_soft: #4d4d4d; --_mute: #6b6b6b; --_quiet: #767676; --_join: #8f8f8f;
  --_line: #ebebeb; --_line-2: #dedede; --_paper: #fff; --_well: #fafafa;
  --_green: #0a6b34; --_green-t: #e3f5ea; --_orange: #a83a04; --_orange-t: #fdebe1; --_violet: #5b34d6; --_violet-t: #efeafd;
  --_chip: #f0f0f0; --_ul: #b5b5b5; color-scheme: light;
  --ink: var(--tensile-ink, var(--_ink)); --soft: var(--tensile-soft, var(--_soft));
  --mute: var(--tensile-mute, var(--_mute)); --quiet: var(--tensile-quiet, var(--_quiet));
  --line: var(--tensile-line, var(--_line)); --line-2: var(--tensile-line-strong, var(--_line-2));
  --paper: var(--tensile-paper, var(--_paper)); --well: var(--tensile-well, var(--_well));
  --green: var(--tensile-good, var(--_green)); --green-t: var(--tensile-good-tint, var(--_green-t));
  --orange: var(--tensile-warn, var(--_orange)); --orange-t: var(--tensile-warn-tint, var(--_orange-t));
  --violet: var(--tensile-agent, var(--_violet)); --violet-t: var(--tensile-agent-tint, var(--_violet-t)); --chip: var(--_chip); --ul: var(--_ul);
  --accent: var(--tensile-accent, var(--_accent, var(--ink)));
  --on-accent: var(--tensile-on-accent, var(--_on-accent, var(--paper)));
  --s1: 4px; --s2: 8px; --s3: 12px; --s4: 16px; --s5: 24px; --s6: 32px;
  --ctl: 48px; --say: 34px; --amt: 96px;
  --r-btn: var(--tensile-radius-button, 100px); --r-field: 12px; --r-frame: var(--tensile-radius-frame, 28px); --r-sm: 8px;
  --display: var(--tensile-font-display, "TensileGeist", "Geist", "TensileInter", system-ui, sans-serif);
  --text: var(--tensile-font-text, "TensileInter", "Inter", system-ui, sans-serif);
  --mono: var(--tensile-font-mono, "TensileGeistMono", "Geist Mono", ui-monospace, monospace);
  --track: -0.05em; --track-amt: -0.06em; --w-key: 640; --w-join: 520;
  display: block; container-type: inline-size; color: var(--ink);
  font: 400 14px/20px var(--text); -webkit-font-smoothing: antialiased;
}
:host([hidden]), :host([data-off]) { display: none; }
:host([data-theme="dark"]) {${dark}}
@media (prefers-color-scheme: dark) { :host([data-theme="auto"]) {${dark}} }
:host([data-density="compact"]) { --s2: 6px; --s3: 8px; --s4: 12px; --s5: 16px; --s6: 24px; --ctl: 40px; --say: 28px; --amt: 76px; }
:host([data-radius="sharp"]) { --r-btn: var(--tensile-radius-button, 2px); --r-field: 2px; --r-frame: var(--tensile-radius-frame, 4px); --r-sm: 2px; }
:host([data-radius="soft"]) { --r-btn: var(--tensile-radius-button, 10px); --r-field: 8px; --r-frame: var(--tensile-radius-frame, 18px); --r-sm: 6px; }
:host([data-font="tight"]) { --display: var(--tensile-font-display, "Inter Tight", "TensileInter", system-ui, sans-serif); --track: -0.045em; --w-key: 620; --w-join: 560; }
:host([data-font="serif"]) { --display: var(--tensile-font-display, "Newsreader", "Iowan Old Style", Georgia, serif); --track: -0.025em; --track-amt: -0.035em; --w-key: 560; --w-join: 420; --say: 38px; }
:host([data-font="serif"][data-density="compact"]) { --say: 31px; }
:host([data-font="system"]) { --display: var(--tensile-font-display, system-ui, -apple-system, "Segoe UI", sans-serif); --text: var(--tensile-font-text, system-ui, -apple-system, "Segoe UI", sans-serif); --mono: var(--tensile-font-mono, ui-monospace, monospace); --track: -0.03em; --track-amt: -0.04em; }

* { box-sizing: border-box; }
[hidden] { display: none !important; }
:focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; }
.num { font-variant-numeric: tabular-nums lining-nums; }
.vh { position: absolute; width: 1px; height: 1px; overflow: hidden; clip-path: inset(50%); white-space: nowrap; }

.scr { width: 100%; max-width: 390px; margin: 0 auto; background: var(--paper); border: 1px solid var(--line-2); border-radius: var(--r-frame); padding: var(--s5); display: flex; flex-direction: column; overflow-wrap: anywhere; }
.app { display: flex; align-items: center; gap: var(--s2); font: 600 15px/20px var(--display); letter-spacing: -0.02em; min-height: 24px; color: var(--ink); }
.lm { width: 24px; height: 24px; border-radius: var(--r-sm); background: var(--accent); color: var(--on-accent); display: grid; place-items: center; font: 700 13px/1 var(--display); flex: none; }
.li { height: 24px; max-width: 96px; object-fit: contain; display: block; }

.say { font: var(--w-key) var(--say)/1.06 var(--display); letter-spacing: var(--track); margin: var(--s5) 0; text-wrap: balance; color: var(--ink); }
.say:focus { outline: none; }
.say .j { font-weight: var(--w-join); color: var(--tensile-join, var(--_join)); }
:host([data-font="serif"]) .say .j { font-style: italic; }
.say .ok { color: var(--green); }
.say .warn { color: var(--orange); }
.say .l { display: block; }
.agent { color: var(--violet); }
.amt { display: block; font-size: var(--amt); line-height: 0.84; letter-spacing: var(--track-amt); white-space: nowrap; overflow: hidden; margin: 0.16em 0 0.1em -0.04em; padding-bottom: 0.04em; font-variant-numeric: tabular-nums lining-nums; }
.amt .cur { font-size: 0.5em; vertical-align: 0.74em; margin-right: 0.04em; letter-spacing: 0; font-weight: var(--w-join); color: var(--tensile-join, var(--_join)); }

.ttl { margin: var(--s5) 0 var(--s4); }
.ttl h2 { font: 600 22px/28px var(--display); letter-spacing: -0.025em; margin: 0; text-wrap: balance; color: var(--ink); }
.ttl h2:focus { outline: none; }
.ttl .lead { color: var(--soft); margin: var(--s1) 0 0; font-size: 15px; line-height: 22px; text-wrap: pretty; }

.body, .stack { display: flex; flex-direction: column; gap: var(--s3); }
.acts { display: flex; flex-direction: column; gap: var(--s2); margin-top: var(--s1); }
.btn { appearance: none; display: inline-flex; align-items: center; justify-content: center; gap: var(--s2); width: 100%; min-height: var(--ctl); padding: 0 var(--s5); border-radius: var(--r-btn); border: 1px solid var(--line-2); background: var(--paper); color: var(--ink); font: 500 15px/1.2 var(--text); cursor: pointer; transition: transform 120ms ease; text-align: center; }
.btn:active { transform: scale(0.98); }
.btn.fill { background: var(--accent); border-color: var(--accent); color: var(--on-accent); }
.btn.sm { min-height: 40px; font-size: 14px; }
.btn[aria-disabled="true"], .btn:disabled { background: var(--well); color: var(--soft); border-color: var(--line-2); cursor: default; }
.lnk { appearance: none; background: none; border: 0; padding: 0 var(--s2); min-height: 40px; align-self: center; font: 500 14px/20px var(--text); color: var(--ink); text-decoration: underline; text-decoration-color: var(--ul); text-underline-offset: 3px; cursor: pointer; }
.lnk.in { min-height: 24px; padding: 0; font-size: 13px; }
.f label { display: block; font: 500 13px/18px var(--text); color: var(--mute); }
.f .hint { font-size: 13px; line-height: 18px; color: var(--mute); margin: var(--s1) 0 0; }
.fi { position: relative; }
input { width: 100%; height: var(--ctl); border: 0; border-bottom: 1.5px solid var(--ink); border-radius: 0; padding: 0; font: 400 16px/1 var(--text); color: var(--ink); background: transparent; }
input::placeholder { color: var(--quiet); opacity: 1; }
input:focus-visible { outline: 0; border-bottom-width: 2.5px; border-color: var(--accent); }
input[aria-invalid="true"] { border-color: var(--orange); }
input.code { font-family: var(--mono); font-size: 17px; letter-spacing: 0.24em; }
input.code::placeholder { letter-spacing: 0; font-family: var(--text); font-size: 16px; }
.afk { position: absolute; right: 0; top: 50%; transform: translateY(-50%); color: var(--mute); display: grid; }
.afk svg { width: 18px; height: 18px; }
.fi:has(.afk) input { padding-right: 28px; }
.or { display: flex; align-items: center; gap: var(--s3); margin: var(--s3) 0 var(--s1); color: var(--mute); font-size: 13px; line-height: 1; }
.or::before, .or::after { content: ""; flex: 1; border-top: 1px solid var(--line); }
.as { display: flex; align-items: center; justify-content: space-between; gap: var(--s2); margin: 0; font-weight: 500; min-width: 0; }
.as .lnk { padding: 0; min-height: 32px; font-size: 13px; flex: none; }
.nm { display: flex; flex-direction: column; min-width: 0; flex: 1; }
.nm b { font-weight: 500; }
.nm small { font-size: 12.5px; line-height: 18px; color: var(--mute); }
.chip { display: inline-flex; align-items: center; height: 22px; padding: 0 9px; border-radius: min(var(--r-btn), 100px); font: 500 12px/1 var(--text); background: var(--chip); color: var(--soft); white-space: nowrap; flex: none; }
.chip.green { background: var(--green-t); color: var(--green); }
.chip.orange { background: var(--orange-t); color: var(--orange); }
.cap { font-size: 13px; line-height: 18px; color: var(--mute); margin: 0; text-wrap: pretty; }
.fine { color: var(--soft); font-size: 15px; line-height: 22px; margin: 0; text-wrap: pretty; }
.done { display: flex; flex-direction: column; gap: var(--s3); align-items: flex-start; }
.done p { margin: 0; font: var(--w-key) 26px/30px var(--display); letter-spacing: -0.03em; text-wrap: balance; color: var(--ink); }
.done .lnk { align-self: flex-start; padding: 0; }
.subject { display: flex; gap: var(--s3); align-items: center; }
.since { margin: 0; padding: 0; list-style: none; display: flex; flex-direction: column; gap: var(--s2); color: var(--soft); text-wrap: pretty; }
.since li { position: relative; padding-left: 18px; }
.since li::before { content: ""; position: absolute; left: 0; top: 9px; width: 8px; height: 2px; border-radius: 1px; background: var(--orange); }
.since.ok li::before { background: var(--green); }
.err { margin: 0; font-size: 13px; line-height: 18px; color: var(--orange); }
.note { margin: 0; font-size: 13px; line-height: 18px; color: var(--soft); }
.gl { width: 22px; height: 22px; flex: none; display: inline-block; }
.gl.agent { color: var(--violet); }

/* sessions */
.tree, .tree ul, .log, .inbox { list-style: none; margin: 0; padding: 0; }
.node.dev { border-top: 1px solid var(--line); padding: var(--s1) 0; }
.row { display: flex; align-items: center; gap: 10px; min-height: 44px; min-width: 0; }
.dev > .row .nm b { font: 600 17px/22px var(--display); letter-spacing: -0.02em; }
.node.ag > .row .nm b { color: var(--violet); font-size: 15px; }
.node.ag { position: relative; padding-left: 22px; }
.node.ag::before { content: ""; position: absolute; left: 10px; top: 0; width: 8px; height: 22px; border-left: 1.5px solid var(--ink); border-bottom: 1.5px solid var(--ink); border-bottom-left-radius: 6px; }
.rv { appearance: none; border: 0; background: none; padding: 0 2px; min-height: 40px; min-width: 44px; font: 500 13px/1 var(--text); color: var(--ink); text-decoration: underline; text-decoration-color: var(--ul); text-underline-offset: 3px; cursor: pointer; flex: none; }
.rv[aria-disabled="true"] { color: var(--orange); text-decoration: none; cursor: default; }
.revoked > .row .nm b { text-decoration: line-through; }
.acct .acts { margin-top: var(--s4); }

/* approvals inbox */
.req { border-top: 1px solid var(--line); padding: var(--s3) 0; display: flex; flex-direction: column; gap: var(--s2); }
.req .what { margin: 0; font-size: 15px; line-height: 22px; }
.req .what b { color: var(--violet); font-weight: 600; }
.two { display: grid; grid-template-columns: 1fr 1fr; gap: var(--s2); }

/* activity */
.vrow { display: flex; align-items: center; justify-content: space-between; flex-wrap: wrap; gap: 0 var(--s2); margin: calc(var(--s3) * -1) 0 var(--s2); color: var(--mute); font-size: 13px; }
.vrow .lnk { padding: 0; font-size: 13px; min-height: 32px; flex: none; }
.vrow > .lnk:only-child { margin-left: auto; }
.ev { display: grid; grid-template-columns: 24px minmax(0, 1fr); column-gap: 10px; align-items: start; padding: 9px 0; border-top: 1px solid var(--line); }
.ev .who { grid-row: 1 / 3; padding-top: 1px; display: flex; }
.ev .who .gl { width: 24px; height: 24px; }
.ev .what { margin: 0; font-size: 14.5px; line-height: 20px; text-wrap: pretty; }
.ev .what b { font-weight: 600; }
.ev .what b.agent { color: var(--violet); }
.ev time { color: var(--mute); font-size: 12.5px; line-height: 18px; }
.seal { display: none; }

/* setup */
.steps { list-style: none; margin: 0; padding: 0; display: flex; flex-direction: column; }
.step { border-top: 1px solid var(--line); padding: var(--s3) 0; }
.step:first-child { border-top-color: var(--ink); }
.step:last-child { padding-bottom: 0; }
.st { display: flex; align-items: center; gap: 10px; min-height: 26px; margin: 0; font: inherit; }
.st b { font-weight: 500; flex: 1; }
.n { width: 24px; height: 24px; border-radius: var(--r-sm); border: 1px solid var(--line-2); font: 600 12px/1 var(--text); display: grid; place-items: center; flex: none; }
.step.on .n { background: var(--accent); border-color: var(--accent); color: var(--on-accent); }
.sb { display: flex; flex-direction: column; gap: var(--s3); padding-top: var(--s3); }
.codes { font: 400 12px/20px var(--mono); margin: 0; padding: 10px 12px; background: var(--well); border: 1px solid var(--line); border-radius: min(var(--r-field), 10px); overflow-x: auto; color: var(--ink); }
.qr { align-self: center; width: 164px; padding: 6px; border-radius: 12px; background: #fff; border: 1px solid var(--line); }
.qr svg { display: block; width: 100%; }
.key { font: 500 13px/20px var(--mono); color: var(--ink); overflow-wrap: anywhere; }

/* wide: a page section instead of a card */
@container (min-width: 720px) {
  .wide .scr { max-width: none; border: 0; border-radius: 0; padding: var(--s6) 0; background: transparent; }
  .wide .app { display: none; }
  .wide .say, .wide .ttl { text-align: center; margin: 0 auto var(--s6); max-width: 720px; }
  .wide .say { font-size: calc(var(--say) * 1.5); }
  .wide .vrow { justify-content: center; gap: 16px; margin: calc(var(--s5) * -1) 0 var(--s6); }
  .wide .vrow > .lnk:only-child { margin-left: 0; }
  .wide .acts { align-items: center; margin-top: var(--s6); }
  .wide .acts .btn { width: auto; min-height: 40px; font-size: 14px; }
  .wide .tree { display: flex; flex-wrap: wrap; justify-content: center; gap: var(--s5) 32px; align-items: start; max-width: 964px; margin: 0 auto; }
  .wide .tree > .node { flex: 0 1 300px; min-width: 0; border-top: 1.5px solid var(--ink); padding-top: var(--s2); }
  .wide .log, .wide .inbox { max-width: 960px; margin: 0 auto; width: 100%; }
  .wide .ev { grid-template-columns: 24px minmax(0, 1fr) 150px 72px; align-items: center; column-gap: 20px; }
  .wide .ev .who { grid-row: auto; }
  .wide .seal { display: block; font: 400 12px/18px var(--mono); color: var(--mute); text-align: right; }
  .wide .req { flex-direction: row; align-items: center; justify-content: space-between; }
  .wide .req .two { flex: none; width: 260px; }
}
@media (prefers-reduced-motion: reduce) {
  *, *::before, *::after { transition: none !important; animation: none !important; }
}
`

/** The @font-face rules for the bundled fonts, relative to `base`. */
export function fontFaces(base: string): string {
  const face = (family: string, file: string) =>
    `@font-face{font-family:"${family}";font-weight:100 900;font-style:normal;font-display:swap;src:url("${base}${file}") format("woff2")}`
  return face('TensileGeist', 'geist.woff2') + face('TensileInter', 'inter.woff2') + face('TensileGeistMono', 'geist-mono.woff2')
}
