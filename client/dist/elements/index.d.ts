import { Approval, Approvals } from './approvals.ts';
import { ActivityLog, Sessions, WasntMe } from './account.ts';
import { SignIn, SignUp, StepUp } from './auth.ts';
import { RecoveryCodes, TwoStep } from './setup.ts';
export { configure, type GlobalConfig, TensileElement } from './base.ts';
export { defaults, type Options } from './config.ts';
export { english } from './text.ts';
export { ActivityLog, Approval, Approvals, RecoveryCodes, Sessions, SignIn, SignUp, StepUp, TwoStep, WasntMe };
/** The tag name of each element. */
export declare const elements: {
    readonly 'tensile-sign-in': typeof SignIn;
    readonly 'tensile-sign-up': typeof SignUp;
    readonly 'tensile-step-up': typeof StepUp;
    readonly 'tensile-approval': typeof Approval;
    readonly 'tensile-approvals': typeof Approvals;
    readonly 'tensile-sessions': typeof Sessions;
    readonly 'tensile-wasnt-me': typeof WasntMe;
    readonly 'tensile-activity': typeof ActivityLog;
    readonly 'tensile-two-step': typeof TwoStep;
    readonly 'tensile-recovery-codes': typeof RecoveryCodes;
};
