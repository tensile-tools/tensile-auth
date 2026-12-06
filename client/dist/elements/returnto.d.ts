/** The query parameter that carries the path to go back to after sign-in. */
export declare const returnToParam = "return_to";
/**
 * `s` when sign-in may send the browser there, or undefined: a path that
 * starts with one `/`, with no scheme, host, or fragment, no backslash,
 * space, or control character, no decoded path that starts with `//`, no
 * `.` or `..` segment, plain or percent-encoded, and at most 2048
 * characters. A URL parser removes dot segments, so `/.//evil.example`
 * would resolve to `//evil.example`, another host. It matches
 * authhttp.SafeReturnTo.
 */
export declare function safeReturnTo(s: string | null | undefined): string | undefined;
/** The safe return-to path in a query string such as `location.search`, or undefined. */
export declare function returnToFrom(search: string): string | undefined;
/** `href` with `back` as its return-to path, or `href` alone when `back` isn't safe. */
export declare function withReturnTo(href: string, back: string | undefined): string;
/** Where to go after sign-in: the safe `return_to` of this page's URL, as an absolute URL on this origin, or undefined. */
export declare function returnToHere(): string | undefined;
/** `href` carrying this page's own `return_to` on, for a link between sign-in and sign-up. */
export declare function carryReturnTo(href: string): string;
