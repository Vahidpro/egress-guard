import type { EgressViolation } from "./types.js";

/**
 * Thrown in `enforce` mode when an unauthorized egress or secret exfiltration is blocked.
 */
export class EgressBlockedError extends Error {
  override readonly name = "EgressBlockedError";
  readonly violation: EgressViolation;

  constructor(violation: EgressViolation) {
    super(`[egress-guard] Blocked ${violation.channel} egress to ${violation.origin}: ${violation.reason}`);
    this.violation = violation;
    Object.setPrototypeOf(this, new.target.prototype);
  }
}

export function isEgressBlockedError(error: unknown): error is EgressBlockedError {
  return error instanceof EgressBlockedError;
}
