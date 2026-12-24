import { act, cleanup, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { createEgressGuard } from "../src/guard.js";
import { useEgressGuard } from "../src/react/use-egress-guard.js";
import { useEgressViolations } from "../src/react/use-egress-violations.js";

afterEach(() => {
  cleanup();
});

describe("egress-guard/react hooks", () => {
  it("reacts to mode changes and new violations via useEgressGuard and useEgressViolations", async () => {
    const origFetch = globalThis.fetch;
    globalThis.fetch = vi.fn(async () => new Response("ok")) as typeof globalThis.fetch;

    const guard = createEgressGuard({ mode: "enforce", allowOrigins: ["self"] });
    guard.install();

    function SecurityPanel() {
      const snap = useEgressGuard(guard);
      const { violations, clear } = useEgressViolations(guard);
      return (
        <div>
          <span data-testid="mode">{snap.mode}</span>
          <span data-testid="blocked">{snap.blockedCount}</span>
          <span data-testid="count">{violations.length}</span>
          <button onClick={clear}>Clear</button>
        </div>
      );
    }

    render(<SecurityPanel />);
    expect(screen.getByTestId("mode").textContent).toBe("enforce");
    expect(screen.getByTestId("blocked").textContent).toBe("0");

    await act(async () => {
      await fetch("https://malicious.test/steal").catch(() => {});
    });

    expect(screen.getByTestId("blocked").textContent).toBe("1");
    expect(screen.getByTestId("count").textContent).toBe("1");

    act(() => {
      screen.getByText("Clear").click();
    });

    expect(screen.getByTestId("count").textContent).toBe("0");

    guard.destroy();
    globalThis.fetch = origFetch;
  });
});
