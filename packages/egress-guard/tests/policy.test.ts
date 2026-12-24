import { describe, expect, it } from "vitest";
import { isTargetAllowed, parseTargetUrl, PolicyAuditor } from "../src/policy.js";

describe("origin policy matching & PolicyAuditor", () => {
  const selfOrigin = "https://app.vahidparsafar.com";

  it("matches self, exact origins, wildcard subdomains, and WebSocket origins safely", () => {
    const allow = ["self", "https://api.vahidparsafar.com", "*.sentry.io"];

    expect(
      isTargetAllowed(parseTargetUrl("/api/me", selfOrigin), allow, "fetch", { selfOrigin })
    ).toBe(true);
    expect(
      isTargetAllowed(parseTargetUrl("wss://app.vahidparsafar.com/ws", selfOrigin), allow, "websocket", {
        selfOrigin,
      })
    ).toBe(true);
    expect(
      isTargetAllowed(
        parseTargetUrl("https://api.vahidparsafar.com/v1/orders", selfOrigin),
        allow,
        "fetch",
        { selfOrigin }
      )
    ).toBe(true);
    expect(
      isTargetAllowed(
        parseTargetUrl("https://o1234.ingest.sentry.io/api/1/envelope/", selfOrigin),
        allow,
        "fetch",
        { selfOrigin }
      )
    ).toBe(true);

    // Must NOT match lookalike suffix domains
    expect(
      isTargetAllowed(parseTargetUrl("https://evilsentry.io/steal", selfOrigin), allow, "fetch", {
        selfOrigin,
      })
    ).toBe(false);
    expect(
      isTargetAllowed(parseTargetUrl("https://evil-c2.example/collect", selfOrigin), allow, "fetch", {
        selfOrigin,
      })
    ).toBe(false);
  });

  it("blocks javascript: URLs and data: scripts while permitting data: images by default", () => {
    expect(
      isTargetAllowed(parseTargetUrl("javascript:alert(1)", selfOrigin), ["*"], "dom-script", {
        selfOrigin,
      })
    ).toBe(false);
    expect(
      isTargetAllowed(parseTargetUrl("data:text/javascript,alert(1)", selfOrigin), ["*"], "dom-script", {
        selfOrigin,
      })
    ).toBe(false);
    expect(
      isTargetAllowed(parseTargetUrl("data:image/png;base64,AAAA", selfOrigin), ["self"], "dom-img", {
        selfOrigin,
      })
    ).toBe(true);
  });

  it("records observed origins and exports a normalized AuditPolicy", () => {
    const auditor = new PolicyAuditor();
    auditor.record("fetch", selfOrigin);
    auditor.record("fetch", "https://api.vahidparsafar.com");
    auditor.record("beacon", "https://o1.ingest.sentry.io");

    const policy = auditor.exportPolicy(selfOrigin);
    expect(policy.allowOrigins).toContain("self");
    expect(policy.allowOrigins).toContain("https://api.vahidparsafar.com");
    expect(policy.byChannel.beacon).toEqual(["https://o1.ingest.sentry.io"]);
  });
});
