import type { SecretMatch, SecretPattern } from "./types.js";

const DEFAULT_SECRET_PATTERNS: readonly SecretPattern[] = [
  { id: "jwt", regex: /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{8,}\b/g },
  { id: "bearer-token", regex: /\bBearer\s+[A-Za-z0-9._~+/=-]{16,}\b/gi },
  { id: "openai-key", regex: /\bsk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{20,}\b/g },
  { id: "stripe-key", regex: /\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b/g },
  { id: "github-token", regex: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b/g },
  { id: "aws-key", regex: /\bAKIA[0-9A-Z]{16}\b/g },
];

const SENSITIVE_KEY_HINT = /token|jwt|auth|secret|session|api[_-]?key|credential|password/i;

export function redactSecret(raw: string): string {
  const clean = raw.trim();
  if (clean.length <= 10) return "[REDACTED]";
  return `${clean.slice(0, 6)}...[REDACTED]`;
}

export function extractBodyText(body: unknown): string {
  if (body == null) return "";
  if (typeof body === "string") return body;
  if (typeof URLSearchParams !== "undefined" && body instanceof URLSearchParams) {
    return body.toString();
  }
  if (typeof FormData !== "undefined" && body instanceof FormData) {
    const parts: string[] = [];
    body.forEach((value, key) => {
      if (typeof value === "string") {
        parts.push(`${key}=${value}`);
      }
    });
    return parts.join("&");
  }
  if (body instanceof ArrayBuffer || ArrayBuffer.isView(body)) {
    try {
      const view =
        body instanceof ArrayBuffer
          ? new Uint8Array(body)
          : new Uint8Array(body.buffer, body.byteOffset, Math.min(body.byteLength, 8192));
      return new TextDecoder().decode(view.slice(0, 8192));
    } catch {
      return "";
    }
  }
  return "";
}

export function extractHeadersText(headers: unknown): string {
  if (!headers) return "";
  if (typeof Headers !== "undefined" && headers instanceof Headers) {
    const out: string[] = [];
    headers.forEach((v, k) => out.push(`${k}: ${v}`));
    return out.join("\n");
  }
  if (Array.isArray(headers)) {
    return headers.map((pair) => (Array.isArray(pair) ? `${pair[0]}: ${pair[1]}` : "")).join("\n");
  }
  if (typeof headers === "object") {
    return Object.entries(headers as Record<string, unknown>)
      .map(([k, v]) => `${k}: ${String(v)}`)
      .join("\n");
  }
  return "";
}

interface StorageSecretEntry {
  readonly key: string;
  readonly value: string;
  readonly encoded: string;
  readonly base64: string | null;
}

function safeBase64(value: string): string | null {
  try {
    return typeof btoa === "function" ? btoa(value) : null;
  } catch {
    return null;
  }
}

function collectStorageSecrets(
  explicitKeys: readonly string[] | undefined
): StorageSecretEntry[] {
  const explicitSet = new Set(explicitKeys ?? []);
  const entries: StorageSecretEntry[] = [];
  const seenValues = new Set<string>();

  const add = (key: string, value: string | null) => {
    if (!value || value.length < 12 || seenValues.has(value)) return;
    if (!explicitSet.has(key) && !SENSITIVE_KEY_HINT.test(key)) return;
    seenValues.add(value);
    entries.push({
      key,
      value,
      encoded: encodeURIComponent(value),
      base64: safeBase64(value),
    });
  };

  const scanStore = (store: Storage | undefined) => {
    if (!store) return;
    try {
      for (let i = 0; i < store.length; i++) {
        const k = store.key(i);
        if (k) add(k, store.getItem(k));
      }
    } catch {
      // Storage blocked by browser privacy policy
    }
  };

  if (typeof localStorage !== "undefined") scanStore(localStorage);
  if (typeof sessionStorage !== "undefined") scanStore(sessionStorage);

  if (typeof document !== "undefined" && typeof document.cookie === "string" && document.cookie) {
    for (const part of document.cookie.split(";")) {
      const idx = part.indexOf("=");
      if (idx > 0) {
        add(part.slice(0, idx).trim(), part.slice(idx + 1).trim());
      }
    }
  }

  return entries;
}

export interface ScanInput {
  readonly url: string;
  readonly headersText?: string | undefined;
  readonly bodyText?: string | undefined;
}

export interface ScanOptions {
  readonly scanSecrets?: boolean | undefined;
  readonly scanStorageSecrets?: boolean | undefined;
  readonly sensitiveStorageKeys?: readonly string[] | undefined;
  readonly secretPatterns?: readonly SecretPattern[] | undefined;
}

export function scanForSecrets(input: ScanInput, options?: ScanOptions): SecretMatch[] {
  if (options?.scanSecrets === false) return [];

  const patterns = options?.secretPatterns
    ? [...DEFAULT_SECRET_PATTERNS, ...options.secretPatterns]
    : DEFAULT_SECRET_PATTERNS;

  const sources: Array<{ source: SecretMatch["source"]; text: string }> = [
    { source: "url", text: input.url },
    { source: "headers", text: input.headersText ?? "" },
    { source: "body", text: input.bodyText ?? "" },
  ];

  const matches: SecretMatch[] = [];
  const seen = new Set<string>();

  for (const { source, text } of sources) {
    if (!text) continue;
    for (const pattern of patterns) {
      pattern.regex.lastIndex = 0;
      const found = pattern.regex.exec(text);
      if (found) {
        const dedup = `${pattern.id}:${source}`;
        if (!seen.has(dedup)) {
          seen.add(dedup);
          matches.push({
            rule: pattern.id,
            source,
            preview: redactSecret(found[0]),
          });
        }
      }
    }
  }

  if (options?.scanStorageSecrets !== false) {
    const combined = `${input.url}\n${input.headersText ?? ""}\n${input.bodyText ?? ""}`;
    if (combined.length >= 12) {
      const secrets = collectStorageSecrets(options?.sensitiveStorageKeys);
      for (const secret of secrets) {
        if (
          combined.includes(secret.value) ||
          combined.includes(secret.encoded) ||
          (secret.base64 !== null && secret.base64.length >= 12 && combined.includes(secret.base64))
        ) {
          const dedup = `storage:${secret.key}`;
          if (!seen.has(dedup)) {
            seen.add(dedup);
            matches.push({
              rule: `storage:${secret.key}`,
              source: "storage",
              preview: redactSecret(secret.value),
            });
          }
        }
      }
    }
  }

  return matches;
}
