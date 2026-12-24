import { afterEach, describe, expect, it, vi } from "vitest";
import { createEgressGuard } from "../src/guard.js";
import { createSentryReporter, createWebhookReporter } from "../src/reporters.js";

describe("Sentry and Webhook reporters", () => {
  const originalFetch = globalThis.fetch;
  const originalSendBeacon = navigator.sendBeacon;

  afterEach(() => {
    globalThis.fetch = originalFetch;
    Object.defineProperty(navigator, "sendBeacon", {
      value: originalSendBeacon,
      configurable: true,
      writable: true,
    });
    vi.restoreAllMocks();
  });

  it("forwards redacted violations to duck-typed Sentry client", async () => {
    const addBreadcrumb = vi.fn();
    const captureMessage = vi.fn();
    const nativeFetch = vi.fn(async () => new Response("ok"));
    globalThis.fetch = nativeFetch as typeof globalThis.fetch;

    const guard = createEgressGuard({
      mode: "report-only",
      allowOrigins: ["self"],
      reporters: [createSentryReporter({ addBreadcrumb, captureMessage })],
    });
    guard.install();

    await fetch("https://rogue-endpoint.test/collect");

    expect(addBreadcrumb).toHaveBeenCalledTimes(1);
    expect(captureMessage).toHaveBeenCalledTimes(1);
    expect(captureMessage.mock.calls[0]?.[0]).toContain("unauthorized-origin");

    guard.destroy();
  });

  it("sends webhook telemetry via pristine sendBeacon without triggering guard recursion and deduplicates", async () => {
    const pristineBeacon = vi.fn(() => true);
    Object.defineProperty(navigator, "sendBeacon", {
      value: pristineBeacon,
      configurable: true,
      writable: true,
    });
    globalThis.fetch = vi.fn(async () => new Response("ok")) as typeof globalThis.fetch;

    const guard = createEgressGuard({
      mode: "report-only",
      allowOrigins: ["self"],
      reporters: [createWebhookReporter("https://siem.internal.test/ingest", { dedupeWindowMs: 60_000 })],
    });
    guard.install();

    await fetch("https://evil-repeat.test/1");
    await fetch("https://evil-repeat.test/2");

    // Deduplicated to 1 webhook call and did NOT recurse into egress-guard violations
    expect(pristineBeacon).toHaveBeenCalledTimes(1);
    expect(guard.getSnapshot().totalViolations).toBe(2);

    guard.destroy();
  });
});
