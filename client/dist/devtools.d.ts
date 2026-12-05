import type { AuthClient } from './client.ts';
export interface DevToolsOptions {
    /** Where authhttp.DevTools is mounted. Default `/auth/dev`. */
    endpoint?: string;
}
/**
 * Mounts the developer panel and returns a function that removes it. It
 * shows the principal, its assurance, methods, and freshness, and buttons
 * to make the session stale or switch to recovery mode, so step-up and
 * recovery screens can be tried in seconds.
 */
export declare function mountDevTools(client: AuthClient, opts?: DevToolsOptions): () => void;
