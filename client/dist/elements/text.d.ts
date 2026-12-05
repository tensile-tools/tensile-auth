export declare const english: Readonly<Record<string, string>>;
/** Fills {name} values in a template. A missing value becomes empty. */
export declare function fill(template: string, vars?: Record<string, string | number>): string;
/** One run of a sentence: its text and how it is shown. */
export interface Run {
    /** The run's template, which may hold {name} values. */
    text: string;
    kind: 'key' | 'join' | 'ok' | 'warn' | 'value';
    /** The name of the value, for a `value` run. */
    name?: string;
}
/**
 * Splits a template into runs: [words] are `join`, *words* are `ok`,
 * !words! are `warn`, and the rest is `key`. A {name} outside markup is a
 * `value` run of its own, so the caller can render it, for example in
 * bold; inside markup it stays in its run's text. The caller fills values
 * after splitting, so a value never adds markup.
 */
export declare function runs(template: string): Run[];
/** The plain text of a template: its markup removed and its values filled. */
export declare function plain(template: string, vars?: Record<string, string | number>): string;
