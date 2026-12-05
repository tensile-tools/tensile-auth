import { type AuthClient, type Outcome } from '../client.ts';
import { type Options } from './config.ts';
import { fill } from './text.ts';
/** HTML that is already safe to insert. */
export declare class Html {
    readonly s: string;
    constructor(s: string);
    toString(): string;
}
/** Escapes text for HTML. */
export declare const esc: (s: string) => string;
/** A template tag that escapes every value that isn't Html. */
export declare function html(strings: TemplateStringsArray, ...vals: unknown[]): Html;
/** Values for a text template: text, which is escaped, or Html. */
export type Vars = Record<string, string | number | Html>;
/** Renders a text template: [join] grey, *ok* green, !warn! orange, and values. */
export declare function rich(template: string, vars: Vars): Html;
/** The options and client every element starts from. */
export interface GlobalConfig extends Partial<Options> {
    /** The client every element uses, unless it has its own. Default: `createAuthClient()`. */
    client?: AuthClient;
}
/**
 * Sets options for every element on the page, and the client they share.
 * An element's own `config`, properties, and attributes win over these.
 * Calling it again merges, and every element renders again.
 */
export declare function configure(c: GlobalConfig): void;
/** The element-specific attributes each element observes, besides the options. */
export type ElementAttrs = readonly string[];
/** The base class of the elements. */
export declare abstract class TensileElement extends HTMLElement {
    /** Attributes this element reads besides the options. */
    static attrs: ElementAttrs;
    static get observedAttributes(): string[];
    /** The state the element shows, such as `start` or `done`. */
    protected state: string;
    /** An error to show, or empty. */
    protected error: string;
    /** A message that isn't an error, such as "a link is on its way", or empty. */
    protected notice: string;
    /** What the person typed, by input name. */
    protected values: Record<string, string>;
    /** True while a request runs; actions wait. */
    protected busy: boolean;
    protected readonly root: ShadowRoot;
    private readonly view;
    private readonly liveRegion;
    private readonly dyn;
    private focusNext;
    /** True after the session ended, until the next sign-in. */
    private lost;
    /** The load generation: every session change bumps it, so a load that started before drops its result. */
    private gen;
    private started;
    /** Options set as properties. */
    _props: Partial<Record<keyof Options, unknown>>;
    private ownConfig;
    private ownClient;
    constructor();
    /** Options for this element only, as one object. */
    get config(): Partial<Options> | undefined;
    set config(c: Partial<Options> | undefined);
    /** The auth client this element uses. Default: the one `configure` set, or `createAuthClient()`. */
    get client(): AuthClient;
    set client(c: AuthClient);
    /** The options in force: defaults, then configure(), then `config`, then properties, then attributes. */
    get options(): Options;
    connectedCallback(): void;
    disconnectedCallback(): void;
    attributeChangedCallback(name: string, old: string | null, next: string | null): void;
    /** Whether the element shows at all under o; a section turned off hides it. */
    protected on(_o: Options): boolean;
    /** Loads again, for example after the client changes. It does nothing while signed out. */
    reload(): void;
    /**
     * Follows the session. When it ends, by sign-out, expiry, or a
     * revocation in any tab, the element forgets what it loaded at once and
     * shows the signed-out state. It never fetches then: a fetch would get
     * 401 and report the lost session again. It loads once more only after
     * the next sign-in, which clears the flag.
     */
    private sessionChanged;
    /** True while this element would show the signed-out prompt, if it owned it. */
    wantsPrompt(): boolean;
    /** True while the session that the element showed has ended. */
    protected get signedOut(): boolean;
    /** The load generation now. A load reads it before it awaits, and passes it to `stale` after. */
    protected get generation(): number;
    /** Whether a load that started at generation g must drop its result: the session changed since, or ended. */
    protected stale(g: number): boolean;
    /** Drops every piece of the person's data that the element loaded. */
    protected forget(): void;
    /** The signed-out state: what ended, and a way to sign in. */
    protected signedOutBody(o: Options): Html;
    /**
     * The ways to sign in from a signed-out state: a passkey, unless the
     * app turned passkeys off, and a link to `sign-in-href` when it is set.
     */
    protected signInActions(o: Options, fine?: string): Html;
    /** The state before the first load: the element's title, and a quiet line that says it is loading. */
    protected loadingBody(o: Options, title: string): Html;
    /** Signs in again with a passkey from the signed-out state. */
    private signInAgain;
    /** Loads what the element shows. */
    protected load(): Promise<void>;
    /** Runs action `name`, started by `from`. */
    protected abstract act(name: string, from: HTMLElement): Promise<void>;
    /** Renders the element's content under the frame. */
    protected abstract body(o: Options): Html;
    /** True for elements that turn into a page section when wide. */
    protected wide: boolean;
    /** True for elements that load the signed-in person's data again when the session changes, in any tab. */
    protected followsSession: boolean;
    private offSession;
    private run;
    /** Renders again with the options in force. */
    update(): void;
    /** Runs after each render, for measuring. */
    protected rendered(): void;
    /** Moves to state s, clears the error, renders, and moves focus to the new content. */
    protected go(s: string): void;
    /** Shows an error, announced by its role="alert". */
    protected fail(msg: string): void;
    /** Announces msg to screen readers without moving focus. */
    protected announce(msg: string): void;
    /**
     * Dispatches a DOM event that bubbles out of the shadow root. It
     * returns false when a listener called preventDefault on a cancelable
     * event.
     */
    protected emit(name: string, detail?: unknown, cancelable?: boolean): boolean;
    /** The template for key, from the `text` option or English. */
    protected tpl(key: string): string;
    /** The plain text for key, with {appName} and vars filled. */
    protected t(key: string, vars?: Record<string, string | number>): string;
    /** The rendered text for key. */
    protected r(key: string, vars?: Vars): Html;
    /** Renders a template that isn't a key, such as one chosen at run time. */
    protected rt(template: string, vars?: Vars): Html;
    protected app(): string;
    /** What to show for an outcome that isn't ok. */
    protected explain(r: Outcome<unknown>): string;
    /** Shows a failed outcome and dispatches `problem`. */
    protected failWith(r: Outcome<unknown>): void;
    /** The frame: the app header, then the body. */
    private frame;
    /** The headline: the large sentence, or a quiet title with an optional lead. */
    protected heading(o: Options, sentence: Html, title: string, lead?: Html | string): Html;
    /** The error paragraph, or a notice that isn't an error, when there is one. */
    protected err(): Html | string;
    /** A finished state: a chip, a sentence, and an optional link. */
    protected done(chip: string, tone: string, text: Html | string, back?: {
        label: string;
        action: string;
    }): Html;
    /** A labelled input. */
    protected field(name: string, label: string, attrs: Html, opts?: {
        hint?: string;
        after?: Html;
        invalid?: boolean;
    }): Html;
}
/** A same-origin URL to go to, or undefined for anything else. */
export declare function sameOrigin(url: string | null): string | undefined;
/** Glyphs, drawn in currentColor. */
export declare const glyph: {
    key: Html;
    agent: Html;
    laptop: Html;
    phone: Html;
    token: Html;
    app: Html;
    you: Html;
};
export { fill };
