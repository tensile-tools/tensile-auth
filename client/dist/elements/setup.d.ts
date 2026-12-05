import { type Html, TensileElement } from './base.ts';
import type { Options } from './config.ts';
/** Shared steps for showing, saving, and checking recovery codes. */
declare abstract class CodesElement extends TensileElement {
    protected followsSession: boolean;
    protected codes: string[] | undefined;
    protected confirming: boolean;
    protected copied: boolean;
    protected forget(): void;
    /** The codes step: make, show, copy, download, and type one back. */
    protected codesBlock(): Html;
    /** Runs the codes actions; it returns true when it handled name. */
    protected codesAct(name: string, from: HTMLElement): Promise<boolean>;
    private focusCodes;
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
export declare class TwoStep extends CodesElement {
    private uri;
    /** The app's status, or undefined until it loads. */
    private status;
    /** True while setup replaces an app that was on or locked, so the codes step is skipped. */
    private again;
    protected on(o: Options): boolean;
    private steps;
    protected body(o: Options): Html;
    /** The app is on: when it was set up, and Replace and Remove. */
    private onBody;
    /** Too many wrong codes locked the app: set it up again, or remove it. */
    private lockedBody;
    /** Asks before Remove or Replace, which turn the current app off. */
    private confirmBody;
    private stepBody;
    protected forget(): void;
    /** The state the status calls for: on, locked, or the first setup step. */
    private stateFor;
    /**
     * Reads the app's status, then shows it. Setup with recovery codes off
     * starts at the scan step, without moving focus.
     */
    protected load(): Promise<void>;
    private toScan;
    /** Removes the app. It returns false when the server refused, after showing why. */
    private removeApp;
    protected act(name: string, from: HTMLElement): Promise<void>;
}
/**
 * `<tensile-recovery-codes>`: makes a new set of recovery codes, shows
 * them with Copy and Download, and asks for one back.
 *
 * Events: `codes-saved`, `problem`.
 */
export declare class RecoveryCodes extends CodesElement {
    protected on(o: Options): boolean;
    protected body(o: Options): Html;
    protected act(name: string, from: HTMLElement): Promise<void>;
}
export {};
