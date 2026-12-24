export type EgressMode = "enforce" | "report-only" | "dev-audit";

export type EgressChannel =
  | "fetch"
  | "xhr"
  | "beacon"
  | "websocket"
  | "dom-script"
  | "dom-img"
  | "dom-iframe"
  | "dom-link"
  | "tamper";

export type ViolationKind = "unauthorized-origin" | "secret-leak" | "prototype-tamper";

export interface SecretPattern {
  readonly id: string;
  readonly regex: RegExp;
}

export interface SecretMatch {
  readonly rule: string;
  readonly source: "url" | "headers" | "body" | "storage";
  readonly preview: string;
}

export interface EgressViolation {
  readonly id: string;
  readonly timestamp: number;
  readonly mode: EgressMode;
  readonly blocked: boolean;
  readonly kind: ViolationKind;
  readonly channel: EgressChannel;
  readonly url: string;
  readonly origin: string;
  readonly reason: string;
  readonly secrets: readonly SecretMatch[];
  readonly stackHint?: string | undefined;
}

export interface AuditPolicy {
  readonly generatedAt: string;
  readonly allowOrigins: readonly string[];
  readonly byChannel: Readonly<Record<string, readonly string[]>>;
}

export interface EgressReporter {
  (violation: EgressViolation): void;
}

export interface EgressGuardConfig {
  /** Operational mode. Defaults to "report-only". */
  mode?: EgressMode | undefined;
  /**
   * Allowed origins/host patterns, e.g. ["self", "https://api.example.com", "*.sentry.io"].
   * Defaults to ["self"].
   */
  allowOrigins?: readonly string[] | undefined;
  /** Enable secret & token exfiltration scanning on outbound requests. Defaults to true. */
  scanSecrets?: boolean | undefined;
  /** Scan localStorage, sessionStorage, and document.cookie values for exfiltration. Defaults to true. */
  scanStorageSecrets?: boolean | undefined;
  /** Explicit storage/cookie key names treated as sensitive (in addition to heuristic key names). */
  sensitiveStorageKeys?: readonly string[] | undefined;
  /** Custom secret regex patterns. */
  secretPatterns?: readonly SecretPattern[] | undefined;
  /** Watch dynamic DOM injections (<script>, <img>, <iframe>, <link>). Defaults to true. */
  guardDom?: boolean | undefined;
  /** Allow data: URLs on <img> / <link>. Defaults to true. */
  allowDataUrls?: boolean | undefined;
  /** Allow blob: URLs on <img> / <link> / fetch. Defaults to true. */
  allowBlobUrls?: boolean | undefined;
  /** Maximum violations retained in memory for snapshots. Defaults to 100. */
  maxHistory?: number | undefined;
  /** Primary callback invoked whenever a violation is detected. */
  onViolation?: EgressReporter | undefined;
  /** Additional reporters (e.g. createSentryReporter, createWebhookReporter). */
  reporters?: readonly EgressReporter[] | undefined;
}

export interface EgressGuardSnapshot {
  readonly isInstalled: boolean;
  readonly mode: EgressMode;
  readonly allowOrigins: readonly string[];
  readonly totalViolations: number;
  readonly blockedCount: number;
  readonly reportedCount: number;
  readonly allowedCount: number;
  readonly violations: readonly EgressViolation[];
  readonly observedOrigins: readonly string[];
}

export interface EgressGuard {
  install(): void;
  destroy(): void;
  setMode(mode: EgressMode): void;
  setAllowOrigins(origins: readonly string[]): void;
  checkIntegrity(): EgressViolation[];
  getViolations(): readonly EgressViolation[];
  clearViolations(): void;
  exportAuditPolicy(): AuditPolicy;
  getSnapshot(): EgressGuardSnapshot;
  subscribe(listener: () => void): () => void;
}

export interface SentryLikeClient {
  addBreadcrumb?: (breadcrumb: {
    category?: string;
    message?: string;
    level?: string;
    data?: Record<string, unknown>;
  }) => void;
  captureMessage?: (
    message: string,
    context?: {
      level?: string;
      tags?: Record<string, string>;
      extra?: Record<string, unknown>;
    }
  ) => void;
}
