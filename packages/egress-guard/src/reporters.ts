import { getPristineApis } from "./interceptors.js";
import type { EgressReporter, EgressViolation, SentryLikeClient } from "./types.js";

export interface SentryReporterOptions {
  /** Only call captureMessage when blocked or when secrets are detected. Defaults to false (captures all). */
  highSeverityOnly?: boolean | undefined;
}

/**
 * Zero-dependency duck-typed Sentry reporter compatible with @sentry/browser,
 * @sentry/react, and @sentry/nextjs without bundling any Sentry SDK.
 */
export function createSentryReporter(
  sentry: SentryLikeClient,
  options?: SentryReporterOptions
): EgressReporter {
  return (violation: EgressViolation) => {
    const level =
      violation.blocked || violation.secrets.length > 0 || violation.kind === "prototype-tamper"
        ? "error"
        : "warning";

    sentry.addBreadcrumb?.({
      category: "egress-guard",
      message: `${violation.blocked ? "Blocked" : "Reported"} ${violation.channel} -> ${violation.origin}`,
      level,
      data: {
        kind: violation.kind,
        channel: violation.channel,
        origin: violation.origin,
        secretRules: violation.secrets.map((s) => s.rule),
      },
    });

    if (options?.highSeverityOnly && level !== "error") {
      return;
    }

    sentry.captureMessage?.(
      `[egress-guard] ${violation.kind} on ${violation.channel} (${violation.origin})`,
      {
        level,
        tags: {
          "egress.channel": violation.channel,
          "egress.kind": violation.kind,
          "egress.mode": violation.mode,
          "egress.blocked": String(violation.blocked),
        },
        extra: {
          origin: violation.origin,
          reason: violation.reason,
          secrets: violation.secrets,
          stackHint: violation.stackHint,
        },
      }
    );
  };
}

export interface WebhookReporterOptions {
  /** Minimum interval (ms) between deduplicated identical alerts. Defaults to 10000. */
  dedupeWindowMs?: number | undefined;
  /** Optional custom headers (forces pristine fetch instead of sendBeacon). */
  headers?: Record<string, string> | undefined;
}

/**
 * Sends redacted violation telemetry to a security webhook using pristine native
 * `sendBeacon` or `fetch` captured before interception so alerts never recurse.
 */
export function createWebhookReporter(
  endpoint: string,
  options?: WebhookReporterOptions
): EgressReporter {
  const dedupeWindowMs = options?.dedupeWindowMs ?? 10_000;
  const recent = new Map<string, number>();

  return (violation: EgressViolation) => {
    const fingerprint = `${violation.kind}:${violation.channel}:${violation.origin}`;
    const now = Date.now();
    const lastSent = recent.get(fingerprint);
    if (lastSent !== undefined && now - lastSent < dedupeWindowMs) {
      return;
    }
    recent.set(fingerprint, now);

    const payload = JSON.stringify(violation);
    const pristine = getPristineApis();

    if (!options?.headers && pristine.sendBeacon) {
      try {
        const blob =
          typeof Blob !== "undefined"
            ? new Blob([payload], { type: "application/json" })
            : payload;
        if (pristine.sendBeacon(endpoint, blob)) {
          return;
        }
      } catch {
        // fall through to pristine fetch
      }
    }

    if (pristine.fetch) {
      void pristine
        .fetch(endpoint, {
          method: "POST",
          headers: {
            "content-type": "application/json",
            ...options?.headers,
          },
          body: payload,
          keepalive: true,
        })
        .catch(() => {
          // Never throw unhandled rejections from telemetry transport
        });
    }
  };
}

export function createConsoleReporter(): EgressReporter {
  return (violation: EgressViolation) => {
    const prefix = violation.blocked ? "[egress-guard BLOCKED]" : "[egress-guard REPORT]";
    const log = violation.blocked ? console.error : console.warn;
    log(`${prefix} ${violation.channel} -> ${violation.origin} (${violation.reason})`, violation);
  };
}
