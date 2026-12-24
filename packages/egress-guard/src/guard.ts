import { installInterceptors, type EvaluateRequestInput, type InstalledInterceptors } from "./interceptors.js";
import { getCurrentOrigin, isTargetAllowed, parseTargetUrl, PolicyAuditor } from "./policy.js";
import { extractBodyText, extractHeadersText, scanForSecrets } from "./scanner.js";
import type {
  AuditPolicy,
  EgressGuard,
  EgressGuardConfig,
  EgressGuardSnapshot,
  EgressMode,
  EgressViolation,
} from "./types.js";

function extractStackHint(): string | undefined {
  try {
    const stack = new Error().stack;
    if (!stack) return undefined;
    const lines = stack
      .split("\n")
      .map((l) => l.trim())
      .filter((l) => l.startsWith("at ") && !l.includes("egress-guard") && !l.includes("guarded"));
    return lines[0];
  } catch {
    return undefined;
  }
}

function redactUrlForTelemetry(rawHref: string): string {
  try {
    const parsed = new URL(rawHref);
    if (!parsed.search) return parsed.href;
    // Strip query values to avoid leaking tokens embedded in query strings
    const sanitized = new URLSearchParams();
    parsed.searchParams.forEach((_v, k) => sanitized.append(k, "[REDACTED]"));
    return `${parsed.origin}${parsed.pathname}?${sanitized.toString()}`;
  } catch {
    return rawHref.slice(0, 120);
  }
}

export function createEgressGuard(config: EgressGuardConfig = {}): EgressGuard {
  let mode: EgressMode = config.mode ?? "report-only";
  let allowOrigins: string[] = [...(config.allowOrigins ?? ["self"])];
  const maxHistory = Math.max(1, config.maxHistory ?? 100);
  const auditor = new PolicyAuditor();
  const listeners = new Set<() => void>();

  let installed: InstalledInterceptors | null = null;
  let violations: EgressViolation[] = [];
  let totalViolations = 0;
  let blockedCount = 0;
  let reportedCount = 0;
  let allowedCount = 0;
  let seq = 0;

  let snapshot: EgressGuardSnapshot = buildSnapshot();

  function buildSnapshot(): EgressGuardSnapshot {
    return Object.freeze({
      isInstalled: installed !== null,
      mode,
      allowOrigins: Object.freeze([...allowOrigins]),
      totalViolations,
      blockedCount,
      reportedCount,
      allowedCount,
      violations: Object.freeze([...violations]),
      observedOrigins: Object.freeze(auditor.getObservedOrigins()),
    });
  }

  function commit(): void {
    snapshot = buildSnapshot();
    for (const listener of listeners) {
      listener();
    }
  }

  function emitViolation(violation: EgressViolation): void {
    totalViolations += 1;
    if (violation.blocked) {
      blockedCount += 1;
    } else {
      reportedCount += 1;
    }
    violations = [violation, ...violations].slice(0, maxHistory);
    commit();

    try {
      config.onViolation?.(violation);
    } catch {
      // Never let user telemetry callbacks crash app code
    }
    if (config.reporters) {
      for (const reporter of config.reporters) {
        try {
          reporter(violation);
        } catch {
          // ignore
        }
      }
    }
  }

  function evaluate(input: EvaluateRequestInput): EgressViolation | null {
    const selfOrigin = getCurrentOrigin();
    const target = parseTargetUrl(input.url, selfOrigin);

    const newAuditOrigin = auditor.record(input.channel, target.origin);

    const allowed = isTargetAllowed(target, allowOrigins, input.channel, {
      allowDataUrls: config.allowDataUrls,
      allowBlobUrls: config.allowBlobUrls,
      selfOrigin,
    });

    const secrets = allowed
      ? []
      : scanForSecrets(
          {
            url: target.href,
            headersText: extractHeadersText(input.headers),
            bodyText: extractBodyText(input.body),
          },
          {
            scanSecrets: config.scanSecrets,
            scanStorageSecrets: config.scanStorageSecrets,
            sensitiveStorageKeys: config.sensitiveStorageKeys,
            secretPatterns: config.secretPatterns,
          }
        );

    if (allowed && secrets.length === 0) {
      allowedCount += 1;
      if (newAuditOrigin || mode === "dev-audit") {
        commit();
      }
      return null;
    }

    const kind = secrets.length > 0 ? "secret-leak" : "unauthorized-origin";
    const blocked = mode === "enforce";
    const reason =
      secrets.length > 0
        ? `Sensitive credential detected (${secrets.map((s) => s.rule).join(", ")}) targeting unapproved origin`
        : `Origin "${target.origin}" is not in allowOrigins`;

    const violation: EgressViolation = {
      id: `eg-${++seq}`,
      timestamp: Date.now(),
      mode,
      blocked,
      kind,
      channel: input.channel,
      url: redactUrlForTelemetry(target.href),
      origin: target.origin,
      reason,
      secrets,
      stackHint: extractStackHint(),
    };

    emitViolation(violation);
    return violation;
  }

  function reportTamper(surface: string): EgressViolation {
    const violation: EgressViolation = {
      id: `eg-${++seq}`,
      timestamp: Date.now(),
      mode,
      blocked: mode === "enforce",
      kind: "prototype-tamper",
      channel: "tamper",
      url: surface,
      origin: getCurrentOrigin(),
      reason: `Runtime prototype tampering detected on "${surface}"`,
      secrets: [],
      stackHint: extractStackHint(),
    };
    emitViolation(violation);
    return violation;
  }

  return {
    install() {
      if (installed) return;
      installed = installInterceptors(
        { evaluate, reportTamper },
        { guardDom: config.guardDom !== false }
      );
      commit();
    },

    destroy() {
      if (!installed) return;
      installed.destroy();
      installed = null;
      commit();
    },

    setMode(nextMode: EgressMode) {
      if (mode === nextMode) return;
      mode = nextMode;
      commit();
    },

    setAllowOrigins(nextOrigins: readonly string[]) {
      allowOrigins = [...nextOrigins];
      commit();
    },

    checkIntegrity(): EgressViolation[] {
      if (!installed) return [];
      return installed.checkIntegrity();
    },

    getViolations(): readonly EgressViolation[] {
      return violations;
    },

    clearViolations() {
      violations = [];
      totalViolations = 0;
      blockedCount = 0;
      reportedCount = 0;
      allowedCount = 0;
      commit();
    },

    exportAuditPolicy(): AuditPolicy {
      return auditor.exportPolicy(getCurrentOrigin());
    },

    getSnapshot(): EgressGuardSnapshot {
      return snapshot;
    },

    subscribe(listener: () => void): () => void {
      listeners.add(listener);
      return () => {
        listeners.delete(listener);
      };
    },
  };
}

let activeSingleton: EgressGuard | null = null;

/**
 * Convenience helper that creates and immediately installs an EgressGuard.
 * Call as early as possible in your application entrypoint.
 */
export function installEgressGuard(config: EgressGuardConfig = {}): EgressGuard {
  if (activeSingleton) {
    activeSingleton.destroy();
  }
  const guard = createEgressGuard(config);
  guard.install();
  activeSingleton = guard;
  return guard;
}

export function getActiveEgressGuard(): EgressGuard | null {
  return activeSingleton;
}
