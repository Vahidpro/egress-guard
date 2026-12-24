import { useCallback } from "react";
import { getActiveEgressGuard } from "../index.js";
import type { AuditPolicy, EgressGuard, EgressViolation } from "../index.js";
import { useEgressGuard } from "./use-egress-guard.js";

export interface UseEgressViolationsResult {
  readonly violations: readonly EgressViolation[];
  readonly blockedCount: number;
  readonly reportedCount: number;
  readonly totalViolations: number;
  readonly clear: () => void;
  readonly exportPolicy: () => AuditPolicy | null;
}

/**
 * Convenience React hook returning live violation stream, counters, clear(), and exportPolicy().
 */
export function useEgressViolations(guard?: EgressGuard | null): UseEgressViolationsResult {
  const active = guard ?? getActiveEgressGuard();
  const snapshot = useEgressGuard(active);

  const clear = useCallback(() => {
    active?.clearViolations();
  }, [active]);

  const exportPolicy = useCallback(() => {
    return active ? active.exportAuditPolicy() : null;
  }, [active]);

  return {
    violations: snapshot.violations,
    blockedCount: snapshot.blockedCount,
    reportedCount: snapshot.reportedCount,
    totalViolations: snapshot.totalViolations,
    clear,
    exportPolicy,
  };
}
