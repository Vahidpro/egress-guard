# `egress-guard`

> Zero-dependency **Client-Side Runtime Supply-Chain & Data Exfiltration Guard** for modern web apps—protecting `fetch`, `XHR`, `sendBeacon`, `WebSocket`, dynamic DOM injections, and browser storage secrets.

[![npm version](https://img.shields.io/npm/v/egress-guard.svg)](https://www.npmjs.com/package/egress-guard)
[![CI](https://github.com/Vahidpro/egress-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/Vahidpro/egress-guard/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](https://opensource.org/licenses/MIT)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-0-brightgreen.svg)](#)
[![Core Gzip Size](https://img.shields.io/badge/core%20size-5.16KB%20gzip-informational.svg)](#)
[![Live Inspector](https://img.shields.io/badge/live%20demo-Egress%20Inspector-09090b.svg)](https://vahidpro.github.io/egress-guard/)

**[Try the Live Supply-Chain Attack Simulator →](https://vahidpro.github.io/egress-guard/)**

---

## Why `egress-guard`?

Static dependency scanners (`npm audit`, lockfile checks) stop at build time. Once a compromised npm package or third-party script executes inside your user's browser, it acts as a man-in-the-browser—hooking `window.fetch`, reading `localStorage` tokens, or injecting `<script>` / `<img>` exfiltration beacons.

`egress-guard` installs a lightweight runtime defense perimeter (~5.2 KB gzipped, **0 dependencies**) directly in your app entry point:

- **Multi-Channel Egress Allowlisting:** Guards `fetch`, `XMLHttpRequest`, `navigator.sendBeacon`, `WebSocket`, and dynamic DOM `<script>` / `<img>` / `<iframe>` / `<link>` mutations against an allowlist (`"self"`, exact origins, `*.trusted.com`).
- **Secret & Token Leak Scanner (DLP-lite):** Detects JWTs, Bearer tokens, API keys, and sensitive `localStorage` / `sessionStorage` / `document.cookie` values (raw, URL-encoded, or Base64-encoded) leaving toward unapproved origins—and **redacts** secrets before emitting telemetry.
- **Prototype Tamper Tripwire:** Detects post-boot monkey-patching of `window.fetch`, `XHR`, `sendBeacon`, and `WebSocket` via `checkIntegrity()` and restores guarded wrappers.
- **Three Rollout Modes:** `dev-audit` (auto-generates your allowlist policy), `report-only` (streams violations to Sentry/webhook without breaking users), and `enforce` (blocks exfiltration and strips rogue DOM injections).
- **Zero-Dep Integrations:** Duck-typed `createSentryReporter(Sentry)`, pristine-transport `createWebhookReporter(url)`, and optional React 18/19 hooks (`egress-guard/react`).

---

## Installation

```bash
pnpm add egress-guard
# or
npm install egress-guard
```

---

## Quick Start

Install as early as possible in your browser entry point (before third-party widgets or hydrated app code):

```ts
import * as Sentry from "@sentry/browser";
import { createSentryReporter, installEgressGuard } from "egress-guard";

const guard = installEgressGuard({
  mode: process.env.NODE_ENV === "production" ? "enforce" : "dev-audit",
  allowOrigins: ["self", "https://api.yourapp.com", "*.sentry.io"],
  sensitiveStorageKeys: ["auth_token", "refresh_token"],
  reporters: [createSentryReporter(Sentry)],
});

// Optional periodic tamper check
setInterval(() => guard.checkIntegrity(), 15_000);
```

### Generate an Allowlist Automatically (`dev-audit`)

```ts
const policy = guard.exportAuditPolicy();
console.log(JSON.stringify(policy, null, 2));
```

### React 18/19 Subpath (`egress-guard/react`)

```tsx
import { useEgressGuard, useEgressViolations } from "egress-guard/react";

function SecurityStatusBadge() {
  const snapshot = useEgressGuard();
  const { violations, clear } = useEgressViolations();

  return (
    <div>
      <span>Mode: {snapshot.mode} · Blocked: {snapshot.blockedCount}</span>
      <button onClick={clear}>Clear ({violations.length})</button>
    </div>
  );
}
```

---

## API Overview

| Export | Description |
| --- | --- |
| `installEgressGuard(config)` | Creates and immediately installs the singleton runtime guard. |
| `createEgressGuard(config)` | Creates an isolated guard instance (`install`, `destroy`, `setMode`, `setAllowOrigins`, `checkIntegrity`, `exportAuditPolicy`, `getSnapshot`, `subscribe`). |
| `createSentryReporter(sentry, opts?)` | Zero-dependency duck-typed Sentry breadcrumb + message reporter. |
| `createWebhookReporter(url, opts?)` | Rate-limited webhook reporter using pristine pre-interception `sendBeacon`/`fetch`. |
| `createConsoleReporter()` | Structured console output for local development. |
| `EgressBlockedError / isEgressBlockedError` | Typed error thrown when `enforce` mode blocks a request. |
| `egress-guard/react` | SSR-safe `useEgressGuard` and `useEgressViolations` hooks. |

---

## Monorepo & Development

- [`packages/egress-guard`](./packages/egress-guard) — Publishable npm library (`egress-guard` and `egress-guard/react`), dual ESM/CJS + strict `.d.ts`, zero runtime dependencies, ~5.2 KB gzipped core.
- [`apps/playground`](./apps/playground) — Interactive Supply-Chain Attack Simulator & Live Telemetry Playground (auto-deployed to GitHub Pages).

```bash
pnpm install
pnpm build
pnpm typecheck
pnpm test
pnpm verify:pkg
pnpm dev:playground
```

---

## Author

Built by [Vahid Parsafar](https://vahidparsafar.com) · [GitHub](https://github.com/Vahidpro) · MIT License
