# elements

Drop-in sign-in and account screens for tensile-auth, as framework-free Web Components built on the browser client. They follow direction C, "Sentence": one large sentence per screen, with the key nouns in ink and the connecting words in grey.

A Go app gets them from `authroutes.Mount` with no build step, under `/auth/client/elements/`. Every element talks to the routes that `Mount` serves.

## Use them

```html
<script type="module">
  import { configure } from '/auth/client/elements/index.js'
  configure({ appName: 'Acme', theme: 'auto' })
</script>

<tensile-sign-in redirect="/"></tensile-sign-in>

<script type="module">
  document.addEventListener('signed-in', e => console.log('signed in', e.detail))
</script>
```

Importing `index.js` defines every element. Each element renders in its own shadow root, so your page's CSS doesn't leak in; theme it with the custom properties and parts below.

## The elements

| Element | What it shows | Its own attributes |
|---|---|---|
| `<tensile-sign-in>` | "Sign in with passkey", "or", then email and password; a code from an authenticator app or a recovery code when the account needs one | `redirect`: a same-origin URL to open after sign-in. A safe `return_to` path in the page's URL wins over it. `sign-up-href`: a link to your sign-up page, which carries `return_to` on |
| `<tensile-sign-up>` | An email address, then a passkey or a password. A password sign-up ends with "Check your email" | `redirect`, `sign-in-href` |
| `<tensile-step-up>` | "Confirm it's you to remove Ravi Patel." before a sensitive action | `subject`, `action` (for example `to remove`), `detail`, and `purpose` and `resource` to step up for one purpose only |
| `<tensile-approval>` | One agent's request, with Approve, which runs a passkey ceremony whose signature covers the exact action, and Decline | `approval-id`, or set the `approval` property to an `ApprovalView`. Signed out, it says "Sign in to review this request", signs in with a passkey, and then shows the request. `sign-in-href` |
| `<tensile-approvals>` | The person's inbox of requests from their agents, each with Approve and Decline | `refresh`: seconds between checks while the page is visible; default `15`, and `0` turns it off. `sign-in-href` |
| `<tensile-sessions>` | Where the person is signed in, the agents under each device, Revoke, and "Sign out other devices" | `sign-in-href` |
| `<tensile-wasnt-me>` | The latest sign-in with a recovery code that the person can still undo, with "That wasn't me". It renders nothing when there is none | |
| `<tensile-activity>` | The person's audit log and whether every entry matches its seal in the hash chain | `sign-in-href` |
| `<tensile-two-step>` | The authenticator app: says when it is on, with Replace and Remove, or locked, with Set it up again; otherwise sets it up: save recovery codes, scan the QR code, and enter a code | `sign-in-href` |
| `<tensile-recovery-codes>` | A new set of recovery codes, with Copy and Download, and one code typed back | `sign-in-href` |

`sign-in-href` is a link to your sign-in page, which the signed-out state offers with this page as `return_to`. With `methods: "password"`, it is the only way back in, so set it.

An action whose `params` hold `amount` (a decimal string), `currency` (ISO 4217, default `USD`), `payee`, and `for` shows as a payment, with the amount large: "Claude Code wants to pay $31.40 to Hollis Paper Co. for invoice 2041." Any other action shows its summary: "Codex wants to delete the repository acme/old-site."

`<tensile-sessions>`, `<tensile-activity>`, and `<tensile-approvals>` become a page section, with a wider layout and no card, when they are 720 px wide or more.

## Options

Set an option in any of four ways. When an option is set more than once, the later way in this list wins:

1. `configure({...})`, for every element on the page.
2. The `config` property, one object for one element.
3. A JavaScript property, such as `el.appName = 'Acme'`.
4. An attribute, in kebab case, such as `app-name="Acme"`. A boolean attribute is true when present, and false with the value `false`, `0`, `off`, or `no`.

A value that isn't one of the choices is ignored, and so is an `accent` that isn't a hex colour.

### Sign-in methods

| Name | Attribute | Type | Default | What it does |
|---|---|---|---|---|
| `methods` | `methods` | `"passkey"` \| `"password"` \| `"both"` | `"both"` | Sets how people sign in, sign up, and confirm a sensitive action |
| `first` | `first` | `"passkey"` \| `"password"` | `"passkey"` | With `"both"`, sets which method comes first and gets the filled button |
| `autofill` | `autofill` | `boolean` | `true` | Offers saved passkeys in the email field's autofill, and shows a key icon in it |

### Brand

| Name | Attribute | Type | Default | What it does |
|---|---|---|---|---|
| `appName` | `app-name` | `string` | `"Acme"` | Your app's name, in the header and the headlines |
| `logo` | `logo` | `"none"` \| `"letter"` \| `"image"` | `"none"` | A mark before the app name: the first letter on the accent colour, or `logoSrc` |
| `logoSrc` | `logo-src` | `string` | `""` | The image for `logo: "image"`, 24 px high and up to 96 px wide |
| `accent` | `accent` | `"ink"` \| hex colour | `"ink"` | Colours the filled buttons, the letter mark, focus rings, and the current setup step. `"ink"` follows the theme. Text on the accent is white or near-black, whichever has the better contrast |
| `radius` | `radius` | `"sharp"` \| `"soft"` \| `"round"` | `"round"` | 2 px corners, 10 px buttons and an 18 px frame, or pill buttons and a 28 px frame |
| `font` | `font` | `"geist"` \| `"tight"` \| `"serif"` \| `"system"` | `"geist"` | The type pairing. See [Fonts](#fonts) |

### Look

| Name | Attribute | Type | Default | What it does |
|---|---|---|---|---|
| `theme` | `theme` | `"light"` \| `"dark"` \| `"auto"` | `"light"` | `"auto"` follows `prefers-color-scheme` |
| `density` | `density` | `"comfortable"` \| `"compact"` | `"comfortable"` | 48 px controls and a 34 px headline, or 40 px controls and a 28 px headline |
| `headline` | `headline` | `"sentence"` \| `"title"` | `"sentence"` | The large sentence, or a quiet 22 px title with a one-line lead |

### Account sections

Each is a `boolean`, `true` by default. Turning one off hides its element, which renders nothing.

| Name | Attribute | What it does |
|---|---|---|
| `sessions` | `sessions` | Shows `<tensile-sessions>` |
| `agents` | `agents` | Shows the agents in `<tensile-sessions>`, and the approval elements |
| `activity` | `activity` | Shows `<tensile-activity>` |
| `twoStep` | `two-step` | Shows `<tensile-two-step>` |
| `recoveryCodes` | `recovery-codes` | Adds the recovery-code step to `<tensile-two-step>`, and shows `<tensile-wasnt-me>` and `<tensile-recovery-codes>` |

### Text

| Name | Attribute | Type | What it does |
|---|---|---|---|
| `headlineText` | `headline-text` | `string` | Replaces the sign-in headline, in one colour |
| `passkeyLabel` | `passkey-label` | `string` | Replaces "Sign in with passkey" |
| `passwordLabel` | `password-label` | `string` | Replaces "Continue with email" |
| `signUpLabel` | `sign-up-label` | `string` | Replaces the main sign-up button label |
| `text` | `text` (JSON) | `Record<string, string>` | Replaces any text by its key |

Every piece of text has a key, and English is the default. The keys and their English are in [`text.ts`](text.ts), and the module exports them as `english`. In a template, `{name}` is a value, `[words]` are the grey connecting words, `*words*` are green, and `!words!` are orange:

```js
configure({ text: {
  'signIn.headline': 'Good to see you [again.]',
  'sessions.signOutOthers': 'Sign out everywhere else',
} })
```

## Events

Every event bubbles out of the shadow root (`composed: true`), so you can listen on the element or on `document`.

| Event | From | `detail` |
|---|---|---|
| `signed-in` | `<tensile-sign-in>` | The session. Cancelable: call `preventDefault()` to stay instead of following `redirect` |
| `signed-up` | `<tensile-sign-up>` | `{method, data}` for a passkey, cancelable; `{method: "password", confirmed: false}` for a password |
| `needs-factor` | `<tensile-sign-in>` | `{needs}`, for example `["totp"]` |
| `reset-requested` | `<tensile-sign-in>` | `{email}` |
| `stepped-up` | `<tensile-step-up>` | The session |
| `cancelled` | `<tensile-step-up>` | `{}` |
| `approved`, `declined` | `<tensile-approval>`, `<tensile-approvals>` | `{id, action, agent}` |
| `change` | `<tensile-approvals>` | The pending requests |
| `revoked` | `<tensile-sessions>` | `{id, kind}` |
| `signed-out-others` | `<tensile-sessions>` | `{revoked}` |
| `undone` | `<tensile-wasnt-me>` | What was undone: `{sessions, agents, passkeys, totp, password, email}` |
| `kept` | `<tensile-wasnt-me>` | `{session}` |
| `new-codes` | `<tensile-wasnt-me>` | `{}`: show `<tensile-recovery-codes>` |
| `checked` | `<tensile-activity>` | The chain state |
| `codes-saved` | `<tensile-two-step>`, `<tensile-recovery-codes>` | `{}` |
| `two-step-on` | `<tensile-two-step>` | The session |
| `two-step-off` | `<tensile-two-step>` | `{}` |
| `problem` | Every element | The `Outcome` that failed |

## Theming

Set these custom properties on the element or an ancestor:

| Property | What it sets |
|---|---|
| `--tensile-accent`, `--tensile-on-accent` | The accent and the text on it, over the `accent` option |
| `--tensile-ink`, `--tensile-soft`, `--tensile-mute`, `--tensile-quiet`, `--tensile-join` | Text colours, from strongest to the grey connecting words |
| `--tensile-paper`, `--tensile-well`, `--tensile-line`, `--tensile-line-strong` | Backgrounds and rules |
| `--tensile-good`, `--tensile-good-tint`, `--tensile-warn`, `--tensile-warn-tint`, `--tensile-agent`, `--tensile-agent-tint` | Green, orange, and the violet of agent names and the tile behind their mark |
| `--tensile-radius-button`, `--tensile-radius-frame` | Corner radii, over the `radius` option |
| `--tensile-font-display`, `--tensile-font-text`, `--tensile-font-mono` | Font stacks, over the `font` option |

These parts are open to `::part()`: `root`, `frame`, `header`, `headline`, `field`, `input`, `button`, `button-primary`, `link`, `chip`, `divider`, `row`, `step`, `codes`, and `error`.

```css
tensile-sign-in::part(frame) { border: 0; }
tensile-sign-in { --tensile-accent: #0a84ff; }
```

## Fonts

The elements bundle Geist for headlines, Inter for text, and Geist Mono for codes, served from `/auth/client/fonts/` (see [`fonts/`](../../dist/fonts)). Browsers download a font only when an element uses it.

- `font: "tight"` uses Inter Tight and `font: "serif"` uses Newsreader when your page loads them, and fall back to Inter and Georgia otherwise. They aren't bundled.
- `font: "system"` uses the platform's UI font and loads nothing.

## Signed out

Every element after `<tensile-step-up>` in the table above needs a session. When the session ends, or the first request finds none, the page shows one "You're signed out" prompt, not one per element:

- The elements that share a client (the one `configure` sets, unless an element has its own) coordinate. The first of them in document order shows the prompt, and the others collapse: they render nothing and take no space, as `display: none`.
- When the element that shows the prompt leaves the page, the next one shows it.
- After the person signs in again, in this tab or another, each element shows its own content again.
- An element on its own shows the prompt itself, so each element still works alone.

The prompt says "You're signed out. Sign in to continue." with "Sign in with passkey", and "Sign in another way" when `sign-in-href` is set. `<tensile-approval>` says "Sign in to review this request" instead. To give the prompt a place of its own, put the element you want it in first.

## Accessibility

- Every control has a label, and every element moves focus to its headline or first field when its state changes. Loading doesn't move focus.
- Errors use `role="alert"`, and other changes are announced through a polite live region.
- The elements respect `prefers-reduced-motion`, and the dark theme meets the same contrast as the light one.

## Security

- When the session ends, by sign-out, expiry, or a revocation in any tab, every element that shows the person's data or secrets drops it at once. It fetches nothing until the next sign-in, and then loads once. `<tensile-wasnt-me>` hides instead.
- The elements never see a session token: the client keeps sessions in `HttpOnly` cookies.
- `redirect`, `sign-up-href`, and `sign-in-href` are followed only when they are on the page's own origin.
- `return_to` is followed only when it is a relative path on the page's own origin: one leading `/` that isn't followed by `/` or `\`, with no scheme, host, fragment, backslash, space, or control character, no `.` or `..` segment, plain or percent-encoded, and at most 2,048 characters. `authhttp.SafeReturnTo` applies the same rule on the server.
- The styles are constructed style sheets, so the elements work under a Content-Security-Policy without `'unsafe-inline'`.

## Testing

Every element renders into an open shadow root (`attachShadow({ mode: 'open' })`). Playwright's locators pierce open shadow roots, so scope a locator to the element and find controls by role:

```ts
const signIn = page.locator('tensile-sign-in')
await signIn.getByRole('textbox', { name: 'Email' }).fill('pat@example.com')
await signIn.getByRole('button', { name: 'Sign in with passkey' }).click()
await page.locator('tensile-approval').getByRole('button', { name: 'Approve' }).click()
```

Playwright's CSS, text, and role selectors pierce open shadow roots; XPath selectors and `document.querySelector` inside `page.evaluate` don't. For passkeys, add a virtual authenticator through the Chrome DevTools Protocol, with `WebAuthn.enable` and `WebAuthn.addVirtualAuthenticator` on a CDP session from `page.context().newCDPSession(page)`.

## Contents

| Name | What it holds |
|---|---|
| [`index.ts`](index.ts) | The entry point, which defines every element and exports `configure` |
| [`base.ts`](base.ts) | The base class: options, rendering, text, events, focus, and the live region |
| [`auth.ts`](auth.ts) | `<tensile-sign-in>`, `<tensile-sign-up>`, and `<tensile-step-up>` |
| [`approvals.ts`](approvals.ts) | `<tensile-approval>` and `<tensile-approvals>` |
| [`account.ts`](account.ts) | `<tensile-sessions>`, `<tensile-wasnt-me>`, and `<tensile-activity>` |
| [`setup.ts`](setup.ts) | `<tensile-two-step>` and `<tensile-recovery-codes>` |
| [`config.ts`](config.ts) | The options, their defaults, and how they merge |
| [`text.ts`](text.ts) | Every piece of text, in English, by key |
| [`format.ts`](format.ts) | Times, amounts, and summaries |
| [`returnto.ts`](returnto.ts) | The `return_to` path that sign-in follows, and its checks |
| [`qr.ts`](qr.ts) | The QR code encoder for the authenticator setup |
| [`styles.ts`](styles.ts) | The styles |

## See also

- [Browser client](../../README.md)
- [Integration guide](../../../docs/guide.md)
