export { EgressBlockedError, isEgressBlockedError } from "./errors.js";

export { createEgressGuard, getActiveEgressGuard, installEgressGuard } from "./guard.js";

export { isTargetAllowed, parseTargetUrl, PolicyAuditor } from "./policy.js";
export type { AllowCheckOptions, ParsedTarget } from "./policy.js";

export {
  createConsoleReporter,
  createSentryReporter,
  createWebhookReporter,
} from "./reporters.js";
export type { SentryReporterOptions, WebhookReporterOptions } from "./reporters.js";

export { redactSecret, scanForSecrets } from "./scanner.js";
export type { ScanInput, ScanOptions } from "./scanner.js";

export type {
  AuditPolicy,
  EgressChannel,
  EgressGuard,
  EgressGuardConfig,
  EgressGuardSnapshot,
  EgressMode,
  EgressReporter,
  EgressViolation,
  SecretMatch,
  SecretPattern,
  SentryLikeClient,
  ViolationKind,
} from "./types.js";
