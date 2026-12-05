import { type Html, TensileElement } from './base.ts';
import type { Options } from './config.ts';
/**
 * `<tensile-sessions>`: where the person is signed in, the agents under
 * each device, Revoke on each, and "Sign out other devices". Turning
 * `agents` off hides the agents.
 *
 * Events: `revoked` with `{id, kind}`, `signed-out-others` with
 * `{revoked}`, `problem`.
 */
export declare class Sessions extends TensileElement {
    protected followsSession: boolean;
    protected wide: boolean;
    private data;
    private gone;
    private othersOut;
    protected on(o: Options): boolean;
    protected forget(): void;
    protected load(): Promise<void>;
    private name;
    private mark;
    private node;
    protected body(o: Options): Html;
    protected act(name: string, from: HTMLElement): Promise<void>;
}
/**
 * `<tensile-wasnt-me>`: shows the latest sign-in with a recovery code that
 * the person can still undo, and renders nothing when there is none.
 * "That wasn't me" signs that session out and reverses what it changed.
 *
 * Events: `undone` with what was undone, `kept`, `new-codes` when the
 * person asks for new recovery codes, `problem`.
 */
export declare class WasntMe extends TensileElement {
    protected followsSession: boolean;
    private item;
    private result;
    protected on(o: Options): boolean;
    protected forget(): void;
    protected load(): Promise<void>;
    connectedCallback(): void;
    reload(): void;
    protected body(o: Options): Html;
    protected act(name: string): Promise<void>;
}
/**
 * `<tensile-activity>`: the person's audit log, newest first, and whether
 * every entry still matches its seal in the hash chain.
 *
 * Events: `checked` with the chain state, `problem`.
 */
export declare class ActivityLog extends TensileElement {
    protected followsSession: boolean;
    protected wide: boolean;
    private data;
    private more;
    protected on(o: Options): boolean;
    protected forget(): void;
    protected load(): Promise<void>;
    private sentence;
    protected body(o: Options): Html;
    protected act(name: string): Promise<void>;
}
