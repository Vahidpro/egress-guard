import { useCallback, useSyncExternalStore } from "react";
import { getActiveEgressGuard } from "../index.js";
import type { EgressGuard, EgressGuardSnapshot } from "../index.js";

const EMPTY_SNAPSHOT: EgressGuardSnapshot = Object.freeze({
  isInstalled: false,
  mode: "report-only",
  allowOrigins: Object.freeze([]),
  totalViolations: 0,
  blockedCount: 0,
  reportedCount: 0,
  allowedCount: 0,
  violations: Object.freeze([]),
  observedOrigins: Object.freeze([]),
});

const NOOP_SUBSCRIBE = () => () => {};
const GET_EMPTY = () => EMPTY_SNAPSHOT;

/**
 * SSR-safe React hook subscribing to live EgressGuard state and violation telemetry.
 */
export function useEgressGuard(guard?: EgressGuard | null): EgressGuardSnapshot {
  const active = guard ?? getActiveEgressGuard();

  const subscribe = useCallback(
    (onStoreChange: () => void) => (active ? active.subscribe(onStoreChange) : NOOP_SUBSCRIBE()),
    [active]
  );

  const getSnapshot = useCallback(
    () => (active ? active.getSnapshot() : GET_EMPTY()),
    [active]
  );

  return useSyncExternalStore(subscribe, getSnapshot, getSnapshot);
}
