// The options every element reads, with the defaults in options.md, and
// how attributes, properties, and configure() combine. This module has no
// DOM, so the tests run it in Node.
export const defaults = Object.freeze({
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
});
/** The option names. */
export const optionNames = Object.keys(defaults);
const choices = {
    methods: ['passkey', 'password', 'both'],
    first: ['passkey', 'password'],
    logo: ['none', 'letter', 'image'],
    radius: ['sharp', 'soft', 'round'],
    font: ['geist', 'tight', 'serif', 'system'],
    theme: ['light', 'dark', 'auto'],
    density: ['comfortable', 'compact'],
    headline: ['sentence', 'title'],
};
/** `appName` → `app-name`. */
export const attrName = (k) => k.replace(/[A-Z]/g, c => '-' + c.toLowerCase());
/** `app-name` → `appName`. */
export const propName = (a) => a.replace(/-([a-z])/g, (_, c) => c.toUpperCase());
/**
 * Reads one option from an attribute value. A boolean attribute is true
 * when present, unless its value is `false`, `0`, or `off`. `text` takes
 * JSON. A value that isn't one of the choices is ignored.
 */
export function fromAttr(k, v) {
    if (v === null)
        return undefined;
    const d = defaults[k];
    if (typeof d === 'boolean')
        return !['false', '0', 'off', 'no'].includes(v.trim().toLowerCase());
    if (k === 'text') {
        try {
            const o = JSON.parse(v);
            return o && typeof o === 'object' ? o : undefined;
        }
        catch {
            return undefined;
        }
    }
    return v;
}
/**
 * Merges layers of options, lowest first, and checks each value: a value
 * of the wrong type, an unknown choice, or an accent that isn't a hex
 * colour falls back to the layer below. `text` merges key by key.
 */
export function resolve(...layers) {
    const out = { ...defaults, text: {} };
    for (const layer of layers) {
        if (!layer)
            continue;
        for (const k of optionNames) {
            const v = layer[k];
            if (v === undefined || v === null)
                continue;
            const d = defaults[k];
            if (k === 'text') {
                if (typeof v === 'object') {
                    for (const [tk, tv] of Object.entries(v))
                        if (typeof tv === 'string')
                            out.text[tk] = tv;
                }
                continue;
            }
            if (typeof d === 'boolean') {
                if (typeof v === 'boolean')
                    out[k] = v;
                continue;
            }
            if (typeof v !== 'string')
                continue;
            if (choices[k] && !choices[k].includes(v))
                continue;
            if (k === 'accent' && v !== 'ink' && !isHex(v))
                continue;
            out[k] = v;
        }
    }
    return out;
}
/** Reports whether s is a hex colour of 3 or 6 digits. */
export const isHex = (s) => /^#(?:[0-9a-f]{3}){1,2}$/i.test(s);
/** The text colour on an accent: white or near-black, whichever has the better contrast. */
export function onAccent(hex) {
    let h = hex.replace('#', '');
    if (h.length === 3)
        h = [...h].map(c => c + c).join('');
    const [r, g, b] = (h.match(/.{2}/g) ?? ['00', '00', '00']).map(x => {
        const c = parseInt(x, 16) / 255;
        return c <= 0.03928 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4;
    });
    const lum = 0.2126 * r + 0.7152 * g + 0.0722 * b;
    const nearBlack = 0.0056; // the relative luminance of #111
    return 1.05 / (lum + 0.05) >= (lum + 0.05) / (nearBlack + 0.05) ? '#fff' : '#111';
}
