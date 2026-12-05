/** Every option of the elements. An empty config renders them as designed. */
export interface Options {
    /** How people sign in, sign up, and confirm: `passkey`, `password`, or `both`. */
    methods: 'passkey' | 'password' | 'both';
    /** With `methods: "both"`, which method comes first and gets the filled button. */
    first: 'passkey' | 'password';
    /** Offers saved passkeys in the email field's autofill. */
    autofill: boolean;
    /** The app's name, in the header and the headlines. */
    appName: string;
    /** A mark before the app name: `none`, `letter`, or `image` (`logoSrc`). */
    logo: 'none' | 'letter' | 'image';
    /** The image for `logo: "image"`, 24 px high and up to 96 px wide. */
    logoSrc: string;
    /** `ink`, which follows the theme, or a hex colour such as `#7c4dff`. */
    accent: string;
    /** Corner radii: `sharp`, `soft`, or `round`. */
    radius: 'sharp' | 'soft' | 'round';
    /** The type pairing: `geist`, `tight`, `serif`, or `system`. */
    font: 'geist' | 'tight' | 'serif' | 'system';
    /** `light`, `dark`, or `auto`, which follows `prefers-color-scheme`. */
    theme: 'light' | 'dark' | 'auto';
    /** Spacing and control size: `comfortable` or `compact`. */
    density: 'comfortable' | 'compact';
    /** `sentence`, the large sentence, or `title`, a quiet 22 px title. */
    headline: 'sentence' | 'title';
    /** Shows the sessions element. */
    sessions: boolean;
    /** Shows connected agents and the approval elements. */
    agents: boolean;
    /** Shows the activity element. */
    activity: boolean;
    /** Shows the authenticator setup. */
    twoStep: boolean;
    /** Adds the recovery-code step to setup, and shows "That wasn't me" and the recovery codes element. */
    recoveryCodes: boolean;
    /** Replaces the sign-in headline. */
    headlineText: string;
    /** Replaces the passkey button label on the sign-in screen. */
    passkeyLabel: string;
    /** Replaces the email button label on the sign-in screen. */
    passwordLabel: string;
    /** Replaces the main sign-up button label. */
    signUpLabel: string;
    /** Replaces any text by its key, for example `{"signIn.or": "or else"}`. */
    text: Record<string, string>;
}
export declare const defaults: Readonly<Options>;
/** The option names. */
export declare const optionNames: Array<keyof Options>;
/** `appName` → `app-name`. */
export declare const attrName: (k: string) => string;
/** `app-name` → `appName`. */
export declare const propName: (a: string) => string;
/**
 * Reads one option from an attribute value. A boolean attribute is true
 * when present, unless its value is `false`, `0`, or `off`. `text` takes
 * JSON. A value that isn't one of the choices is ignored.
 */
export declare function fromAttr(k: keyof Options, v: string | null): unknown;
/**
 * Merges layers of options, lowest first, and checks each value: a value
 * of the wrong type, an unknown choice, or an accent that isn't a hex
 * colour falls back to the layer below. `text` merges key by key.
 */
export declare function resolve(...layers: Array<Partial<Record<string, unknown>> | undefined>): Options;
/** Reports whether s is a hex colour of 3 or 6 digits. */
export declare const isHex: (s: string) => boolean;
/** The text colour on an accent: white or near-black, whichever has the better contrast. */
export declare function onAccent(hex: string): string;
