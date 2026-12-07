import { type Html, TensileElement } from './base.ts';
import type { Options } from './config.ts';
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
export declare class SignIn extends TensileElement {
    static attrs: string[];
    private autofillStarted;
    private waiting;
    protected load(): Promise<void>;
    disconnectedCallback(): void;
    /** Whether the element has a box: false inside a hidden or `display: none` ancestor. */
    private hasBox;
    /** Starts autofill once the element is shown, for example when the page unhides it. */
    private whenShown;
    protected body(o: Options): Html;
    private ways;
    protected act(name: string): Promise<void>;
    private settle;
    private signedIn;
}
/**
 * `<tensile-sign-up>`: an email address, then a passkey or a password, in
 * the order `methods` and `first` set. A password sign-up ends with "Check
 * your email": the account exists once the person follows the link.
 *
 * Events: `signed-up` (cancelable, as `signed-in` is), `problem`.
 */
export declare class SignUp extends TensileElement {
    static attrs: string[];
    protected body(o: Options): Html;
    protected act(name: string): Promise<void>;
}
/**
 * `<tensile-step-up>`: "Confirm it's you" before a sensitive action. Set
 * `subject` (for example "Ravi Patel"), `action` (for example "to
 * remove"), and `detail` to name the action, and `purpose` and `resource`
 * to step up for that purpose only.
 *
 * Events: `stepped-up`, `cancelled`, `problem`.
 */
export declare class StepUp extends TensileElement {
    static attrs: string[];
    protected body(o: Options): Html;
    protected act(name: string): Promise<void>;
}
