// The elements: drop-in sign-in and account screens built on the browser
// client. Importing this module defines every element:
//
//   <script type="module" src="/auth/client/elements/index.js"></script>
//   <tensile-sign-in app-name="Acme" redirect="/"></tensile-sign-in>

import { Approval, Approvals } from './approvals.ts'
import { ActivityLog, Sessions, WasntMe } from './account.ts'
import { SignIn, SignUp, StepUp } from './auth.ts'
import { RecoveryCodes, TwoStep } from './setup.ts'

export { configure, type GlobalConfig, TensileElement } from './base.ts'
export { defaults, type Options } from './config.ts'
export { english } from './text.ts'
export { ActivityLog, Approval, Approvals, RecoveryCodes, Sessions, SignIn, SignUp, StepUp, TwoStep, WasntMe }

/** The tag name of each element. */
export const elements = {
  'tensile-sign-in': SignIn,
  'tensile-sign-up': SignUp,
  'tensile-step-up': StepUp,
  'tensile-approval': Approval,
  'tensile-approvals': Approvals,
  'tensile-sessions': Sessions,
  'tensile-wasnt-me': WasntMe,
  'tensile-activity': ActivityLog,
  'tensile-two-step': TwoStep,
  'tensile-recovery-codes': RecoveryCodes,
} as const

if (typeof customElements !== 'undefined') {
  for (const [tag, cls] of Object.entries(elements)) if (!customElements.get(tag)) customElements.define(tag, cls)
}
