// The elements: drop-in sign-in and account screens built on the browser
// client. Importing this module defines every element:
//
//   <script type="module" src="/auth/client/elements/index.js"></script>
//   <tensile-sign-in app-name="Acme" redirect="/"></tensile-sign-in>
import { Approval, Approvals } from "./approvals.js";
import { ActivityLog, Sessions, WasntMe } from "./account.js";
import { SignIn, SignUp, StepUp } from "./auth.js";
import { RecoveryCodes, TwoStep } from "./setup.js";
export { configure, TensileElement } from "./base.js";
export { defaults } from "./config.js";
export { english } from "./text.js";
export { ActivityLog, Approval, Approvals, RecoveryCodes, Sessions, SignIn, SignUp, StepUp, TwoStep, WasntMe };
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
};
if (typeof customElements !== 'undefined') {
    for (const [tag, cls] of Object.entries(elements))
        if (!customElements.get(tag))
            customElements.define(tag, cls);
}
