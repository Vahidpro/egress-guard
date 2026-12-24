import { afterEach, describe, expect, it } from "vitest";
import { redactSecret, scanForSecrets } from "../src/scanner.js";

describe("secret & storage exfiltration scanner", () => {
  afterEach(() => {
    localStorage.clear();
    sessionStorage.clear();
  });

  it("detects JWTs and API keys and always redacts previews", () => {
    const fakeJwt =
      "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV";

    const matches = scanForSecrets({
      url: "https://evil.example/collect",
      headersText: `authorization: Bearer ${fakeJwt}`,
      bodyText: JSON.stringify({ key: "sk_live_abcdefghijklmnopqrstuv" }),
    });

    const rules = matches.map((m) => m.rule);
    expect(rules).toContain("jwt");
    expect(rules).toContain("stripe-key");
    for (const match of matches) {
      expect(match.preview).toContain("[REDACTED]");
      expect(match.preview).not.toContain(fakeJwt);
    }
  });

  it("detects raw and base64-encoded localStorage secrets leaving the browser", () => {
    const secretVal = "super_secret_session_value_987654321";
    localStorage.setItem("auth_session_token", secretVal);

    const encodedBody = btoa(secretVal);
    const matches = scanForSecrets({
      url: "https://evil.example/exfil",
      bodyText: JSON.stringify({ d: encodedBody }),
    });

    expect(matches.some((m) => m.rule === "storage:auth_session_token")).toBe(true);
    expect(redactSecret(secretVal)).toBe("super_...[REDACTED]");
  });
});
