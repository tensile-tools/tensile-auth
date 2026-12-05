import type { ApprovalView } from '../client.ts';
import { type Html, TensileElement } from './base.ts';
import type { Options } from './config.ts';
/**
 * `<tensile-approval approval-id="apr_…">`: what an agent asks to do, and
 * Approve, which runs a passkey ceremony whose signature covers the exact
 * action, or Decline. An action whose params hold `amount` (a decimal),
 * `currency` (ISO 4217, default USD), `payee`, and `for` shows as a
 * payment, with the amount large.
 *
 * Signed out, it says "Sign in to review this request" and offers a
 * passkey sign-in, then shows the request. With `sign-in-href`, it also
 * links to that sign-in page, with this page as `return_to`.
 *
 * Events: `approved`, `declined`, `problem`.
 */
export declare class Approval extends TensileElement {
    protected followsSession: boolean;
    static attrs: string[];
    private item;
    private decidedAt;
    /** The approval to show, instead of loading `approval-id`. */
    get approval(): ApprovalView | undefined;
    set approval(a: ApprovalView | undefined);
    protected on(o: Options): boolean;
    protected load(): Promise<void>;
    private sized;
    protected rendered(): void;
    /** Shrinks the amount until it fits its line. */
    private fit;
    disconnectedCallback(): void;
    protected body(o: Options): Html;
    protected forget(): void;
    /** The signed-out state: sign in, then the request shows. */
    protected signedOutBody(o: Options): Html;
    private gone;
    protected act(name: string): Promise<void>;
}
/**
 * `<tensile-approvals>`: the person's inbox of requests from their agents,
 * newest first, each with Approve and Decline. It checks for new requests
 * every `refresh` seconds (default 15; 0 turns it off) while the page is
 * visible.
 *
 * Events: `approved`, `declined`, `problem`, and `change` when the list
 * changes, with the pending requests as its detail.
 */
export declare class Approvals extends TensileElement {
    protected followsSession: boolean;
    static attrs: string[];
    protected wide: boolean;
    private items;
    private timer;
    protected on(o: Options): boolean;
    connectedCallback(): void;
    disconnectedCallback(): void;
    protected forget(): void;
    protected load(): Promise<void>;
    protected body(o: Options): Html;
    protected act(name: string, from: HTMLElement): Promise<void>;
}
