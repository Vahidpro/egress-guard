# `egress-guard` Monorepo

Zero-dependency **Client-Side Runtime Supply-Chain & Data Exfiltration Guard** for modern web applications—protecting `fetch`, `XHR`, `sendBeacon`, `WebSocket`, DOM injections, and browser storage secrets.

## Workspace Layout

- [`packages/egress-guard`](./packages/egress-guard) — Publishable npm library (`egress-guard` and `egress-guard/react`), dual ESM/CJS + strict `.d.ts`, zero runtime dependencies, ~5.2 KB gzipped core.
- [`apps/playground`](./apps/playground) — Interactive Supply-Chain Attack Simulator & Live Telemetry Playground (auto-deployed to GitHub Pages).

## Development Commands

```bash
pnpm install
pnpm build
pnpm typecheck
pnpm test
pnpm verify:pkg
pnpm dev:playground
```

## Author

Built by [Vahid Parsafar](https://vahidparsafar.com) · [GitHub](https://github.com/Vahidpro) · MIT License
