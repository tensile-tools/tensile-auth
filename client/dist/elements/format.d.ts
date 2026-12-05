/** 14:32 or 2:32 PM, in the person's locale and time zone, without a leading zero on the hour. */
export declare function clock(at: Date | string, locale?: string): string;
/** When something was last used: a text key and its values. */
export declare function lastUsed(at: Date | string, now: Date, locale?: string): {
    key: string;
    vars: Record<string, string | number>;
};
/** When an event happened: today, yesterday, or a date, with the time. */
export declare function when(at: Date | string, now: Date, locale?: string): {
    key: string;
    vars: Record<string, string>;
};
/** An amount split for display: the currency sign and the number. */
export interface Amount {
    sign: string;
    number: string;
    /** The whole amount as one string, for screen readers and the lead. */
    text: string;
}
/**
 * Formats a decimal amount, such as "31.40", in an ISO 4217 currency.
 * It returns undefined for anything that isn't a plain decimal or a known
 * currency, so the caller shows the summary instead.
 */
export declare function amount(value: string | undefined, currency?: string, locale?: string): Amount | undefined;
/**
 * Turns an action's summary into the end of "Claude Code wants to …":
 * "Delete the repository acme/api" becomes "delete the repository
 * acme/api.". A summary that starts with a name or an acronym keeps its
 * capital.
 */
export declare function asAction(summary: string): string;
