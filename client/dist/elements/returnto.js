// The return-to path: where sign-in sends a person back to, for example
// the approval page they opened while signed out. It is always a
// relative path on this origin, never a URL, so no page can use it to
// send a person to another site.
/** The query parameter that carries the path to go back to after sign-in. */
export const returnToParam = 'return_to';
const maxReturnTo = 2048;
/**
 * `s` when sign-in may send the browser there, or undefined: a path that
 * starts with one `/`, with no scheme, host, or fragment, no backslash,
 * space, or control character, no decoded path that starts with `//`, no
 * `.` or `..` segment, plain or percent-encoded, and at most 2048
 * characters. A URL parser removes dot segments, so `/.//evil.example`
 * would resolve to `//evil.example`, another host. It matches
 * authhttp.SafeReturnTo.
 */
export function safeReturnTo(s) {
    if (!s || s.length > maxReturnTo || s[0] !== '/' || s.startsWith('//') || s.startsWith('/\\'))
        return undefined;
    if (/[\u0000- \u007f\\#]/.test(s))
        return undefined;
    const raw = s.split('?')[0];
    let path;
    try {
        path = decodeURIComponent(raw);
    }
    catch {
        return undefined;
    }
    if (path.startsWith('//') || path.startsWith('/\\') || /[\\\r\n]/.test(path))
        return undefined;
    if (hasDotSegment(raw) || hasDotSegment(path))
        return undefined;
    try {
        const base = 'https://origin.invalid';
        if (new URL(s, base).origin !== base)
            return undefined;
    }
    catch {
        return undefined;
    }
    return s;
}
/** Whether `p` has a `.` or `..` segment, where `%2e` and `%2E` count as `.`. */
function hasDotSegment(p) {
    return p.split('/').some(seg => {
        const d = seg.replace(/%2e/gi, '.');
        return d === '.' || d === '..';
    });
}
/** The safe return-to path in a query string such as `location.search`, or undefined. */
export function returnToFrom(search) {
    return safeReturnTo(new URLSearchParams(search).get(returnToParam));
}
/** `href` with `back` as its return-to path, or `href` alone when `back` isn't safe. */
export function withReturnTo(href, back) {
    const path = safeReturnTo(back);
    if (!path)
        return href;
    const u = new URL(href);
    u.searchParams.set(returnToParam, path);
    return u.href;
}
/** Where to go after sign-in: the safe `return_to` of this page's URL, as an absolute URL on this origin, or undefined. */
export function returnToHere() {
    if (typeof location === 'undefined')
        return undefined;
    const back = returnToFrom(location.search);
    return back ? new URL(back, location.origin).href : undefined;
}
/** `href` carrying this page's own `return_to` on, for a link between sign-in and sign-up. */
export function carryReturnTo(href) {
    if (typeof location === 'undefined')
        return href;
    return withReturnTo(href, returnToFrom(location.search));
}
