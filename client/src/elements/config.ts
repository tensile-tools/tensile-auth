// The options every element reads, with the defaults in options.md, and
// how attributes, properties, and configure() combine. This module has no
// DOM, so the tests run it in Node.

/** Every option of the elements. An empty config renders them as designed. */
export interface Options {
  /** How people sign in, sign up, and confirm: `passkey`, `password`, or `both`. */
  methods: 'passkey' | 'password' | 'both'
  /** With `methods: "both"`, which method comes first and gets the filled button. */
  first: 'passkey' | 'password'
  /** Offers saved passkeys in the email field's autofill. */
  autofill: boolean
  /** The app's name, in the header and the headlines. */
  appName: string
  /** A mark before the app name: `none`, `letter`, or `image` (`logoSrc`). */
  logo: 'none' | 'letter' | 'image'
  /** The image for `logo: "image"`, 24 px high and up to 96 px wide. */
  logoSrc: string
  /** `ink`, which follows the theme, or a hex colour such as `#7c4dff`. */
  accent: string
  /** Corner radii: `sharp`, `soft`, or `round`. */
  radius: 'sharp' | 'soft' | 'round'
  /** The type pairing: `geist`, `tight`, `serif`, or `system`. */
  font: 'geist' | 'tight' | 'serif' | 'system'
  /** `light`, `dark`, or `auto`, which follows `prefers-color-scheme`. */
  theme: 'light' | 'dark' | 'auto'
  /** Spacing and control size: `comfortable` or `compact`. */
  density: 'comfortable' | 'compact'
  /** `sentence`, the large sentence, or `title`, a quiet 22 px title. */
  headline: 'sentence' | 'title'
  /** Shows the sessions element. */
  sessions: boolean
  /** Shows connected agents and the approval elements. */
  agents: boolean
  /** Shows the activity element. */
  activity: boolean
  /** Shows the authenticator setup. */
  twoStep: boolean
  /** Adds the recovery-code step to setup, and shows "That wasn't me" and the recovery codes element. */
  recoveryCodes: boolean
  /** Replaces the sign-in headline. */
  headlineText: string
  /** Replaces the passkey button label on the sign-in screen. */
  passkeyLabel: string
  /** Replaces the email button label on the sign-in screen. */
  passwordLabel: string
  /** Replaces the main sign-up button label. */
  signUpLabel: string
  /** Replaces any text by its key, for example `{"signIn.or": "or else"}`. */
  text: Record<string, string>
}

export const defaults: Readonly<Options> = Object.freeze({
  methods: 'both',
  first: 'passkey',
  autofill: true,
  appName: 'Acme',
  logo: 'none',
  logoSrc: '',
  accent: 'ink',
  radius: 'round',
  font: 'geist',
  theme: 'light',
  density: 'comfortable',
  headline: 'sentence',
  sessions: true,
  agents: true,
  activity: true,
  twoStep: true,
  recoveryCodes: true,
  headlineText: '',
  passkeyLabel: '',
  passwordLabel: '',
  signUpLabel: '',
  text: {},
})

/** The option names. */
export const optionNames = Object.keys(defaults) as Array<keyof Options>

const choices: Partial<Record<keyof Options, readonly string[]>> = {
  methods: ['passkey', 'password', 'both'],
  first: ['passkey', 'password'],
  logo: ['none', 'letter', 'image'],
  radius: ['sharp', 'soft', 'round'],
  font: ['geist', 'tight', 'serif', 'system'],
  theme: ['light', 'dark', 'auto'],
  density: ['comfortable', 'compact'],
  headline: ['sentence', 'title'],
}

/** `appName` → `app-name`. */
export const attrName = (k: string) => k.replace(/[A-Z]/g, c => '-' + c.toLowerCase())

/** `app-name` → `appName`. */
export const propName = (a: string) => a.replace(/-([a-z])/g, (_, c: string) => c.toUpperCase())

/**
 * Reads one option from an attribute value. A boolean attribute is true
 * when present, unless its value is `false`, `0`, or `off`. `text` takes
 * JSON. A value that isn't one of the choices is ignored.
 */
export function fromAttr(k: keyof Options, v: string | null): unknown {
  if (v === null) return undefined
  const d = defaults[k]
  if (typeof d === 'boolean') return !['false', '0', 'off', 'no'].includes(v.trim().toLowerCase())
  if (k === 'text') {
    try {
      const o = JSON.parse(v) as unknown
      return o && typeof o === 'object' ? o : undefined
    } catch {
      return undefined
    }
  }
  return v
}

/**
 * Merges layers of options, lowest first, and checks each value: a value
 * of the wrong type, an unknown choice, or an accent that isn't a hex
 * colour falls back to the layer below. `text` merges key by key.
 */
export function resolve(...layers: Array<Partial<Record<string, unknown>> | undefined>): Options {
  const out: Options = { ...defaults, text: {} }
  for (const layer of layers) {
    if (!layer) continue
    for (const k of optionNames) {
      const v = layer[k]
      if (v === undefined || v === null) continue
      const d = defaults[k]
      if (k === 'text') {
        if (typeof v === 'object') {
          for (const [tk, tv] of Object.entries(v as Record<string, unknown>)) if (typeof tv === 'string') out.text[tk] = tv
        }
        continue
      }
      if (typeof d === 'boolean') {
        if (typeof v === 'boolean') (out as unknown as Record<string, unknown>)[k] = v
        continue
      }
      if (typeof v !== 'string') continue
      if (choices[k] && !choices[k].includes(v)) continue
      if (k === 'accent' && v !== 'ink' && !isHex(v)) continue
      ;(out as unknown as Record<string, unknown>)[k] = v
    }
  }
  return out
}

/** Reports whether s is a hex colour of 3 or 6 digits. */
export const isHex = (s: string) => /^#(?:[0-9a-f]{3}){1,2}$/i.test(s)

/** The text colour on an accent: white or near-black, whichever has the better contrast. */
export function onAccent(hex: string): string {
  let h = hex.replace('#', '')
  if (h.length === 3) h = [...h].map(c => c + c).join('')
  const [r, g, b] = (h.match(/.{2}/g) ?? ['00', '00', '00']).map(x => {
    const c = parseInt(x, 16) / 255
    return c <= 0.03928 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4
  })
  const lum = 0.2126 * r + 0.7152 * g + 0.0722 * b
  const nearBlack = 0.0056 // the relative luminance of #111
  return 1.05 / (lum + 0.05) >= (lum + 0.05) / (nearBlack + 0.05) ? '#fff' : '#111'
}
