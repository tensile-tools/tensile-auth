// Times, amounts, and summaries as the elements show them. This module has
// no DOM, so the tests run it in Node.
/** 14:32 or 2:32 PM, in the person's locale and time zone, without a leading zero on the hour. */
export function clock(at, locale) {
    return new Date(at).toLocaleTimeString(locale, { hour: 'numeric', minute: '2-digit' });
}
const minute = 60_000;
/** When something was last used: a text key and its values. */
export function lastUsed(at, now, locale) {
    const t = new Date(at);
    const ago = now.getTime() - t.getTime();
    if (ago < 2 * minute)
        return { key: 'time.now', vars: {} };
    if (ago < 60 * minute)
        return { key: 'time.minutes', vars: { count: Math.floor(ago / minute) } };
    if (sameDay(t, now))
        return { key: 'time.hours', vars: { count: Math.floor(ago / (60 * minute)) } };
    if (sameDay(t, new Date(now.getTime() - 24 * 60 * minute)))
        return { key: 'time.yesterday', vars: {} };
    return { key: 'time.on', vars: { date: t.toLocaleDateString(locale, { day: 'numeric', month: 'short' }) } };
}
/** When an event happened: today, yesterday, or a date, with the time. */
export function when(at, now, locale) {
    const t = new Date(at);
    const time = clock(t, locale);
    if (sameDay(t, now))
        return { key: 'time.today', vars: { time } };
    if (sameDay(t, new Date(now.getTime() - 24 * 60 * minute)))
        return { key: 'time.yesterdayAt', vars: { time } };
    return { key: 'time.dateAt', vars: { date: t.toLocaleDateString(locale, { day: 'numeric', month: 'short', ...(t.getFullYear() === now.getFullYear() ? {} : { year: 'numeric' }) }), time } };
}
function sameDay(a, b) {
    return a.getFullYear() === b.getFullYear() && a.getMonth() === b.getMonth() && a.getDate() === b.getDate();
}
/**
 * Formats a decimal amount, such as "31.40", in an ISO 4217 currency.
 * It returns undefined for anything that isn't a plain decimal or a known
 * currency, so the caller shows the summary instead.
 */
export function amount(value, currency = 'USD', locale) {
    if (!value || !/^\d{1,15}(\.\d{1,4})?$/.test(value))
        return undefined;
    let f;
    try {
        const decimals = value.includes('.') ? value.split('.')[1].length : 0;
        f = new Intl.NumberFormat(locale, { style: 'currency', currency, minimumFractionDigits: decimals, maximumFractionDigits: Math.max(decimals, 2) });
    }
    catch {
        return undefined;
    }
    const parts = f.formatToParts(Number(value));
    const sign = parts.filter(p => p.type === 'currency').map(p => p.value).join('');
    const number = parts.filter(p => p.type !== 'currency' && p.type !== 'literal').map(p => p.value).join('');
    return { sign, number, text: f.format(Number(value)) };
}
/**
 * Turns an action's summary into the end of "Claude Code wants to …":
 * "Delete the repository acme/api" becomes "delete the repository
 * acme/api.". A summary that starts with a name or an acronym keeps its
 * capital.
 */
export function asAction(summary) {
    let s = summary.trim();
    if (/^[A-Z][a-z]/.test(s) && !/^[A-Z][a-z]+[A-Z]/.test(s))
        s = s[0].toLowerCase() + s.slice(1);
    return /[.!?”]$/.test(s) ? s : s + '.';
}
