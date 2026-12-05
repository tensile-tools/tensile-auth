// Every piece of text the elements show, in English, by key. Override any
// key with the `text` option. In a template:
//
//   - {name} is a value, such as {appName} or {count};
//   - [words] are connecting words, shown in grey in a sentence headline;
//   - *words* are good news, shown in green;
//   - !words! are a warning, shown in orange.
//
// This module has no DOM, so the tests run it in Node.

export const english: Readonly<Record<string, string>> = Object.freeze({
  // Shared
  'or': 'or',
  'loading': 'Loading…',
  'tryAgain': 'Try again',
  'showAgain': 'Show it again',
  'copy': 'Copy',
  'copied': 'Copied',
  'copyFailed': 'Select the codes and copy them',
  'download': 'Download',
  'continue': 'Continue',
  'cancel': 'Cancel',
  'you': 'You',
  'anAgent': 'An agent',
  'passkey.unsupported': 'This browser can’t use passkeys here.',
  'passkey.none': 'No passkey came back. You may have closed the prompt, or this device has no passkey for {appName}.',
  'passkey.exists': 'This device already has a passkey for {appName}. Sign in instead.',
  'throttled': 'Too many tries. Try again in {seconds} seconds.',
  'failed': 'That didn’t work. Try again.',
  'code.label': 'Code from your app',
  'code.placeholder': '6 digits',
  'code.bad': 'Enter the 6 digits your app shows.',
  'time.now': 'Active now',
  'time.minutes': 'Used {count} min ago',
  'time.hours': 'Used {count} h ago',
  'time.yesterday': 'Used yesterday',
  'time.on': 'Used {date}',
  'time.today': 'Today, {time}',
  'time.yesterdayAt': 'Yesterday, {time}',
  'time.dateAt': '{date}, {time}',

  // Sign in
  'signIn.headline': 'Welcome back [to {appName}.]',
  'signIn.title': 'Sign in to {appName}',
  'signIn.passkey': 'Sign in with passkey',
  'signIn.email': 'Continue with email',
  'signIn.emailLabel': 'Email',
  'signIn.emailPlaceholder': 'you@example.com',
  'signIn.autofillHint': 'Passkeys appear in this field’s autofill',
  'signIn.change': 'Change',
  'signIn.passwordLabel': 'Password',
  'signIn.submit': 'Sign in',
  'signIn.forgot': 'Forgot your password?',
  'signIn.forgotSent': 'If {email} has an account, a link to reset its password is on its way.',
  'signIn.emailMissing': 'Enter your email address.',
  'signIn.code.headline': 'One more step. [Enter the code from your app.]',
  'signIn.code.title': 'Enter the code from your app',
  'signIn.recovery': 'Use a recovery code',
  'signIn.recoveryLabel': 'Recovery code',
  'signIn.useCode': 'Use the code from your app',
  'signIn.signUp': 'Create an account',
  'signIn.done': 'You’re signed in to {appName}.',
  'signIn.doneChip': 'Signed in',

  // Sign up
  'signUp.headline': 'Create your [{appName} account.]',
  'signUp.title': 'Create your account',
  'signUp.emailLabel': 'Email',
  'signUp.passwordLabel': 'Password',
  'signUp.passwordHint': 'At least 15 characters. A long phrase works well.',
  'signUp.passkey': 'Create a passkey',
  'signUp.password': 'Create account',
  'signUp.usePassword': 'Use a password instead',
  'signUp.usePasskey': 'Use a passkey instead',
  'signUp.signIn': 'Sign in instead',
  'signUp.done': 'Welcome to {appName}.',
  'signUp.doneChip': 'Account created',
  'signUp.checkEmail': 'Check your email. A link to confirm {email} is on its way.',
  'signUp.checkEmailChip': 'Almost there',

  // Step-up
  'stepUp.headline': 'Confirm it’s you [{action}] {subject}.',
  'stepUp.headlinePlain': 'Confirm it’s you [to continue.]',
  'stepUp.title': 'Confirm it’s you',
  'stepUp.passkey': 'Confirm with passkey',
  'stepUp.password': 'Confirm',
  'stepUp.passwordLabel': 'Password',
  'stepUp.done': 'Confirmed. You can continue.',
  'stepUp.doneChip': 'Confirmed',
  'stepUp.cancelled': 'Nothing changed.',
  'stepUp.cancelledChip': 'Cancelled',

  // Approve an agent's action
  'approval.headline': '{agent} [wants to] {action}',
  'approval.pay': '{agent} [wants to pay]',
  'approval.payee': '[to] {payee}[{for}.]',
  'approval.payFor': ' for {for}',
  'approval.title': '{agent} asks for your approval',
  'approval.fine': 'Runs once. Expires at {time}.',
  'approval.signed': 'Your passkey signs this exact request: “{summary}”',
  'approval.loading': 'A request from your agent',
  'approval.approve': 'Approve',
  'approval.decline': 'Decline',
  'approval.approved': 'Approved at {time}. {agent} can do this once.',
  'approval.approvedChip': 'Approved',
  'approval.declined': '{agent} can’t do this. It can ask again.',
  'approval.declinedChip': 'Declined',
  'approval.gone': 'It expired, or it was already approved or declined.',
  'approval.goneChip': 'Closed',
  'approval.goneHeadline': 'This request [is closed.]',
  'approval.goneTitle': 'This request is closed',
  'signedOut.headline': 'You’re signed out. [Sign in to continue.]',
  'signedOut.title': 'You’re signed out',
  'signedOut.other': 'Sign in another way',
  'signedOut.reload': 'Reload this page to sign in again.',
  'approval.signIn': 'Sign in [to review this request.]',
  'approval.signInTitle': 'Sign in to review this request',
  'approval.signInFine': 'An agent asks for your approval. After you sign in, the request shows here.',

  // The inbox of approvals
  'approvals.none': 'No requests [are waiting for you.]',
  'approvals.one': '1 request [is waiting for you.]',
  'approvals.many': '{count} requests [are waiting for you.]',
  'approvals.title': 'Requests from your agents',
  'approvals.item': '{agent} wants to {action}',
  'approvals.expires': 'Expires at {time}',
  'approvals.approveLabel': 'Approve: {summary}',
  'approvals.declineLabel': 'Decline: {summary}',

  // Sessions and connected agents
  'sessions.headline': 'You’re signed in on {devices}. [{agents}]',
  'sessions.title': 'Where you’re signed in',
  'sessions.deviceOne': '1 device',
  'sessions.deviceMany': '{count} devices',
  'sessions.agentOne': '1 agent acts for you.',
  'sessions.agentMany': '{count} agents act for you.',
  'sessions.thisDevice': 'This device',
  'sessions.revoke': 'Revoke',
  'sessions.revoked': 'Revoked',
  'sessions.revokeLabel': 'Revoke {name}',
  'sessions.revokedLabel': 'Revoked {name}',
  'sessions.signOutOthers': 'Sign out other devices',
  'sessions.signedOutOthers': 'Other devices are signed out',
  'sessions.browser': 'A browser',
  'sessions.token': 'Token “{name}”',
  'sessions.app': '{name}',

  // That wasn't me
  'wasntMe.headline': 'A recovery code signed in to your account. [Was it you?]',
  'wasntMe.title': 'A recovery code signed in',
  'wasntMe.lead': 'Was it you?',
  'wasntMe.device': 'A new sign-in',
  'wasntMe.hold': 'You can undo it until {time}.',
  'wasntMe.undo': 'That wasn’t me',
  'wasntMe.keep': 'It was me',
  'wasntMe.undoneChip': 'Undone',
  'wasntMe.kept': 'Nothing changed. The sign-in stays.',
  'wasntMe.keptChip': 'Kept',
  'wasntMe.newCodes': 'Make new recovery codes',
  'change.passkey_added': 'Added a passkey.',
  'change.passkey_removed': 'Removed a passkey.',
  'change.recovery_codes_generated': 'Made new recovery codes.',
  'change.totp_enrolled': 'Set up an authenticator app.',
  'change.totp_removed': 'Removed the authenticator app.',
  'change.password_set': 'Set a password.',
  'change.password_changed': 'Changed the password.',
  'change.email_changed': 'Changed the email address.',
  'change.email_change_requested': 'Asked to change the email address.',
  'change.agent_created': 'Gave an agent access.',
  'change.pat_created': 'Made a personal access token.',
  'change.session_revoked': 'Signed out a device.',
  'change.other': 'Made a change ({kind}).',
  'undone.sessions': 'Signed out {count} sessions.',
  'undone.session': 'Signed out 1 session.',
  'undone.agents': 'Turned off {count} agents.',
  'undone.agent': 'Turned off 1 agent.',
  'undone.passkeys': 'Removed {count} passkeys.',
  'undone.passkey': 'Removed 1 passkey.',
  'undone.totp': 'Removed the authenticator app.',
  'undone.password': 'Removed the new password.',
  'undone.email': 'Put back your email address.',
  'undone.codes': 'Deleted the remaining recovery codes.',

  // Activity
  'activity.verified': '*Nothing has changed.* [All {count} entries match their seals.]',
  'activity.verifiedOne': '*Nothing has changed.* [The entry matches its seal.]',
  'activity.partly': '{sealed} of {count} entries are sealed. [The rest get their seals within a minute.]',
  'activity.sealing': '{count} entries [get their seals within a minute.]',
  'activity.sealingOne': '1 entry [gets its seal within a minute.]',
  'activity.seal': 'Seal {seal}',
  'activity.tampered': '!The activity log has changed.! [Tell your administrator.]',
  'activity.unknown': 'Checking the seals. [This takes a moment.]',
  'activity.unavailable': 'The seals couldn’t be checked. [Try again in a minute.]',
  'activity.empty': 'Nothing has happened yet.',
  'activity.title': 'Activity',
  'activity.verifiedAt': 'Checked at {time}.',
  'activity.failedAt': 'The last check at {time} couldn’t run.',
  'activity.checkAgain': 'Check again',
  'activity.more': 'Show older entries',
  'event.session_started': '{who} signed in.',
  'event.session_revoked': '{who} signed out a session.',
  'event.session_delegated': '{agent} started a session, with less access.',
  'event.session_stepped_up': '{who} confirmed it was you.',
  'event.agent_created': '{who} gave {agent} access.',
  'event.agent_revoked': '{who} turned off {agent}.',
  'event.agent_claimed': '{who} claimed {agent}.',
  'event.approval_requested': '{agent} asked to {action}',
  'event.approval_granted': '{who} approved {agent}’s request with a passkey.',
  'event.approval_denied': '{who} declined {agent}’s request.',
  'event.approval_redeemed': '{agent} did what you approved. It ran once.',
  'event.access_denied': '{who} was refused access.',
  'event.passkey_added': '{who} added a passkey.',
  'event.passkey_removed': '{who} removed a passkey.',
  'event.recovery_codes_generated': '{who} made new recovery codes.',
  'event.recovery_codes_confirmed': '{who} saved the recovery codes.',
  'event.recovery_code_used': '{who} signed in with a recovery code.',
  'event.recovery_undone': '{who} undid a sign-in with a recovery code.',
  'event.totp_enrolled': '{who} set up an authenticator app.',
  'event.totp_removed': '{who} removed the authenticator app.',
  'event.password_set': '{who} set a password.',
  'event.password_changed': '{who} changed the password.',
  'event.password_reset': '{who} reset the password.',
  'event.email_changed': '{who} changed the email address.',
  'event.pat_created': '{who} made a personal access token.',
  'event.factor_rejected': 'A sign-in was refused.',
  'event.device_approved': '{who} connected a device.',
  'event.oauth_consented': '{who} connected an app.',
  'event.tool_called': '{agent} used a tool: {action}.',
  'event.other': '{who}: {kind}.',

  // Authenticator setup
  'twoStep.headline': 'Add an authenticator app [in {steps} steps.]',
  'twoStep.title': 'Set up an authenticator app',
  'twoStep.three': 'three',
  'twoStep.two': 'two',
  'twoStep.codes': 'Save your recovery codes',
  'twoStep.scan': 'Scan the code with your app',
  'twoStep.enter': 'Enter the 6-digit code',
  'twoStep.done': '{appName} asks for a code from your app at sign-in.',
  'twoStep.doneChip': 'Turned on',
  'twoStep.stepDone': 'Done',
  'twoStep.qr': 'QR code for your authenticator app',
  'twoStep.key': 'Or type this key:',
  'twoStep.open': 'Open in an authenticator app',
  'twoStep.turnOn': 'Turn it on',
  'twoStep.onHeadline': 'Your authenticator app [is on.]',
  'twoStep.onTitle': 'Authenticator app',
  'twoStep.onLead': '{appName} asks for a code from it at sign-in.',
  'twoStep.app': 'Authenticator app',
  'twoStep.since': 'Set up {date}',
  'twoStep.onChip': 'On',
  'twoStep.replace': 'Replace',
  'twoStep.remove': 'Remove',
  'twoStep.removeHeadline': 'Remove your authenticator app?',
  'twoStep.removeTitle': 'Remove your authenticator app?',
  'twoStep.removeLead': '{appName} stops asking for a code from it at sign-in. If you signed in more than 10 minutes ago, you confirm it’s you first.',
  'twoStep.removeConfirm': 'Remove it',
  'twoStep.removedChip': 'Removed',
  'twoStep.removed': '{appName} no longer asks for a code from your app.',
  'twoStep.setUp': 'Set up an authenticator app',
  'twoStep.replaceHeadline': 'Replace your authenticator app?',
  'twoStep.replaceTitle': 'Replace your authenticator app?',
  'twoStep.replaceLead': 'Your current app stops working when you continue. Then scan the new code and enter a code from it to turn it on again.',
  'twoStep.lockedHeadline': 'Your authenticator app !is locked.!',
  'twoStep.lockedTitle': 'Authenticator app locked',
  'twoStep.lockedLead': 'Too many wrong codes locked it. Set it up again to sign in with a code, or remove it.',
  'twoStep.lockedChip': 'Locked',
  'twoStep.setUpAgain': 'Set it up again',

  // Recovery codes
  'codes.headline': 'Recovery codes [sign you in when your passkey can’t.]',
  'codes.title': 'Recovery codes',
  'codes.cap': 'Each code signs you in once. Making codes replaces the ones you have.',
  'codes.make': 'Make my codes',
  'codes.saved': 'I saved them',
  'codes.confirmLabel': 'To check, type one of the codes',
  'codes.confirm': 'Check it',
  'codes.done': 'Saved. Keep them somewhere safe, away from this device.',
  'codes.doneChip': 'Saved',
  'codes.file': '{appName} recovery codes',
})

/** Fills {name} values in a template. A missing value becomes empty. */
export function fill(template: string, vars: Record<string, string | number> = {}): string {
  return template.replace(/\{(\w+)\}/g, (_, k: string) => (k in vars ? String(vars[k]) : ''))
}

/** One run of a sentence: its text and how it is shown. */
export interface Run {
  /** The run's template, which may hold {name} values. */
  text: string
  kind: 'key' | 'join' | 'ok' | 'warn' | 'value'
  /** The name of the value, for a `value` run. */
  name?: string
}

/**
 * Splits a template into runs: [words] are `join`, *words* are `ok`,
 * !words! are `warn`, and the rest is `key`. A {name} outside markup is a
 * `value` run of its own, so the caller can render it, for example in
 * bold; inside markup it stays in its run's text. The caller fills values
 * after splitting, so a value never adds markup.
 */
export function runs(template: string): Run[] {
  const out: Run[] = []
  const re = /\[([^\]]*)\]|\*([^*]*)\*|!([^!\s][^!]*)!|\{(\w+)\}|([^[*!{]+|[[*!{])/g
  for (const m of template.matchAll(re)) {
    if (m[1] !== undefined) out.push({ text: m[1], kind: 'join' })
    else if (m[2] !== undefined) out.push({ text: m[2], kind: 'ok' })
    else if (m[3] !== undefined) out.push({ text: m[3], kind: 'warn' })
    else if (m[4] !== undefined) out.push({ text: '', kind: 'value', name: m[4] })
    else out.push({ text: m[5], kind: 'key' })
  }
  return out
}

/** The plain text of a template: its markup removed and its values filled. */
export function plain(template: string, vars: Record<string, string | number> = {}): string {
  return runs(template).map(r => (r.kind === 'value' ? String(vars[r.name ?? ''] ?? '') : fill(r.text, vars))).join('')
}
