import type { AuditPolicy, EgressChannel } from "./types.js";

export interface ParsedTarget {
  readonly href: string;
  readonly origin: string;
  readonly protocol: string;
  readonly hostname: string;
}

export function getCurrentOrigin(): string {
  if (typeof location !== "undefined" && typeof location.origin === "string" && location.origin !== "null") {
    return location.origin;
  }
  return "http://localhost";
}

export function parseTargetUrl(rawUrl: string | URL, baseOrigin = getCurrentOrigin()): ParsedTarget {
  const input = typeof rawUrl === "string" ? rawUrl.trim() : rawUrl.href;
  try {
    const parsed = new URL(input, baseOrigin);
    const origin =
      parsed.origin && parsed.origin !== "null"
        ? parsed.origin
        : `${parsed.protocol}//${parsed.host}`;
    return {
      href: parsed.href,
      origin,
      protocol: parsed.protocol,
      hostname: parsed.hostname.toLowerCase(),
    };
  } catch {
    return {
      href: input,
      origin: "unknown",
      protocol: "unknown:",
      hostname: "",
    };
  }
}

function normalizeHttpWsOrigin(origin: string): string {
  return origin.toLowerCase().replace(/\/+$/, "");
}

function matchesRule(target: ParsedTarget, rawRule: string, selfOrigin: string): boolean {
  const rule = rawRule.trim().toLowerCase();
  if (!rule) return false;

  if (rule === "self" || rule === "'self'") {
    if (normalizeHttpWsOrigin(target.origin) === normalizeHttpWsOrigin(selfOrigin)) {
      return true;
    }
    // Allow ws:/wss: on same host as selfOrigin
    try {
      const selfParsed = new URL(selfOrigin);
      return (
        (target.protocol === "ws:" || target.protocol === "wss:") &&
        target.hostname === selfParsed.hostname.toLowerCase() &&
        new URL(target.href).port === selfParsed.port
      );
    } catch {
      return false;
    }
  }

  if (rule === "*") {
    return target.protocol === "https:" || target.protocol === "http:" || target.protocol === "wss:" || target.protocol === "ws:";
  }

  // Wildcard subdomain pattern: *.example.com or https://*.example.com
  const wildcardMatch = rule.match(/^(?:(https?|wss?):\/\/)?\*\.(.+)$/);
  if (wildcardMatch) {
    const reqProto = wildcardMatch[1];
    const baseDomain = wildcardMatch[2]!.replace(/\/.*$/, "");
    if (reqProto && target.protocol !== `${reqProto}:`) {
      return false;
    }
    return target.hostname === baseDomain || target.hostname.endsWith(`.${baseDomain}`);
  }

  // Exact origin pattern with scheme
  if (/^(https?|wss?):\/\//.test(rule)) {
    try {
      const ruleParsed = new URL(rule);
      return normalizeHttpWsOrigin(target.origin) === normalizeHttpWsOrigin(ruleParsed.origin);
    } catch {
      return false;
    }
  }

  // Bare hostname match
  return target.hostname === rule.replace(/\/.*$/, "");
}

export interface AllowCheckOptions {
  readonly allowDataUrls?: boolean | undefined;
  readonly allowBlobUrls?: boolean | undefined;
  readonly selfOrigin?: string | undefined;
}

export function isTargetAllowed(
  target: ParsedTarget,
  allowOrigins: readonly string[],
  channel: EgressChannel,
  options?: AllowCheckOptions
): boolean {
  if (target.protocol === "javascript:") {
    return false;
  }
  if (target.protocol === "data:") {
    if (channel === "dom-script" || channel === "dom-iframe") return false;
    return options?.allowDataUrls !== false;
  }
  if (target.protocol === "blob:") {
    if (channel === "dom-script") return false;
    return options?.allowBlobUrls !== false;
  }

  const selfOrigin = options?.selfOrigin ?? getCurrentOrigin();
  for (const rule of allowOrigins) {
    if (matchesRule(target, rule, selfOrigin)) {
      return true;
    }
  }
  return false;
}

export class PolicyAuditor {
  private readonly origins = new Set<string>();
  private readonly channelMap = new Map<string, Set<string>>();

  record(channel: EgressChannel, origin: string): boolean {
    if (!origin || origin === "unknown") return false;
    const isNew = !this.origins.has(origin);
    this.origins.add(origin);
    let set = this.channelMap.get(channel);
    if (!set) {
      set = new Set<string>();
      this.channelMap.set(channel, set);
    }
    set.add(origin);
    return isNew;
  }

  getObservedOrigins(): string[] {
    return Array.from(this.origins).sort();
  }

  exportPolicy(selfOrigin = getCurrentOrigin()): AuditPolicy {
    const normalizedSelf = normalizeHttpWsOrigin(selfOrigin);
    const allowOrigins = this.getObservedOrigins().map((o) =>
      normalizeHttpWsOrigin(o) === normalizedSelf ? "self" : o
    );
    const deduped = Array.from(new Set(allowOrigins));
    const byChannel: Record<string, string[]> = {};
    for (const [ch, set] of this.channelMap.entries()) {
      byChannel[ch] = Array.from(set).sort();
    }
    return {
      generatedAt: new Date().toISOString(),
      allowOrigins: deduped,
      byChannel,
    };
  }

  clear(): void {
    this.origins.clear();
    this.channelMap.clear();
  }
}
