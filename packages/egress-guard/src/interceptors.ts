import { EgressBlockedError } from "./errors.js";
import type { EgressChannel, EgressViolation } from "./types.js";

export interface PristineApis {
  readonly fetch: typeof globalThis.fetch | undefined;
  readonly sendBeacon: typeof navigator.sendBeacon | undefined;
  readonly xhrOpen: typeof XMLHttpRequest.prototype.open | undefined;
  readonly xhrSend: typeof XMLHttpRequest.prototype.send | undefined;
  readonly xhrSetHeader: typeof XMLHttpRequest.prototype.setRequestHeader | undefined;
  readonly WebSocket: typeof globalThis.WebSocket | undefined;
}

export interface EvaluateRequestInput {
  readonly channel: EgressChannel;
  readonly url: string | URL;
  readonly headers?: unknown;
  readonly body?: unknown;
}

export interface InterceptorCallbacks {
  readonly evaluate: (input: EvaluateRequestInput) => EgressViolation | null;
  readonly reportTamper: (surface: string) => EgressViolation;
}

export interface InstalledInterceptors {
  readonly pristine: PristineApis;
  checkIntegrity(): EgressViolation[];
  destroy(): void;
}

const DOM_CHANNEL_MAP: Record<string, { channel: EgressChannel; attr: "src" | "href" }> = {
  SCRIPT: { channel: "dom-script", attr: "src" },
  IMG: { channel: "dom-img", attr: "src" },
  IFRAME: { channel: "dom-iframe", attr: "src" },
  LINK: { channel: "dom-link", attr: "href" },
};

let activePristine: PristineApis | null = null;

/**
 * Returns the pristine native browser APIs captured before interception,
 * allowing security reporters to send telemetry without recursing into egress-guard.
 */
export function getPristineApis(): PristineApis {
  if (activePristine) return activePristine;
  return {
    fetch: typeof globalThis.fetch === "function" ? globalThis.fetch.bind(globalThis) : undefined,
    sendBeacon:
      typeof navigator !== "undefined" && typeof navigator.sendBeacon === "function"
        ? navigator.sendBeacon.bind(navigator)
        : undefined,
    xhrOpen: typeof XMLHttpRequest !== "undefined" ? XMLHttpRequest.prototype.open : undefined,
    xhrSend: typeof XMLHttpRequest !== "undefined" ? XMLHttpRequest.prototype.send : undefined,
    xhrSetHeader:
      typeof XMLHttpRequest !== "undefined"
        ? XMLHttpRequest.prototype.setRequestHeader
        : undefined,
    WebSocket: typeof globalThis.WebSocket === "function" ? globalThis.WebSocket : undefined,
  };
}

export function installInterceptors(
  callbacks: InterceptorCallbacks,
  options: { guardDom: boolean }
): InstalledInterceptors {
  const rawFetch = typeof globalThis.fetch === "function" ? globalThis.fetch : undefined;
  const rawSendBeacon =
    typeof navigator !== "undefined" && typeof navigator.sendBeacon === "function"
      ? navigator.sendBeacon
      : undefined;
  const rawXhrOpen =
    typeof XMLHttpRequest !== "undefined" ? XMLHttpRequest.prototype.open : undefined;
  const rawXhrSend =
    typeof XMLHttpRequest !== "undefined" ? XMLHttpRequest.prototype.send : undefined;
  const rawXhrSetHeader =
    typeof XMLHttpRequest !== "undefined" ? XMLHttpRequest.prototype.setRequestHeader : undefined;
  const rawWebSocket =
    typeof globalThis.WebSocket === "function" ? globalThis.WebSocket : undefined;

  const pristine: PristineApis = {
    fetch: rawFetch ? rawFetch.bind(globalThis) : undefined,
    sendBeacon: rawSendBeacon ? rawSendBeacon.bind(navigator) : undefined,
    xhrOpen: rawXhrOpen,
    xhrSend: rawXhrSend,
    xhrSetHeader: rawXhrSetHeader,
    WebSocket: rawWebSocket,
  };
  activePristine = pristine;

  let wrappedFetch: typeof globalThis.fetch | undefined;
  let wrappedSendBeacon: typeof navigator.sendBeacon | undefined;
  let wrappedXhrOpen: typeof XMLHttpRequest.prototype.open | undefined;
  let wrappedXhrSend: typeof XMLHttpRequest.prototype.send | undefined;
  let wrappedXhrSetHeader: typeof XMLHttpRequest.prototype.setRequestHeader | undefined;
  let wrappedWebSocket: typeof globalThis.WebSocket | undefined;

  // 1. Intercept globalThis.fetch
  if (rawFetch) {
    wrappedFetch = function guardedFetch(
      input: RequestInfo | URL,
      init?: RequestInit
    ): Promise<Response> {
      const url =
        typeof input === "string" || input instanceof URL
          ? input
          : (input as Request).url;
      const headers = init?.headers ?? (typeof input === "object" && "headers" in input ? input.headers : undefined);
      const body = init?.body;
      const violation = callbacks.evaluate({ channel: "fetch", url, headers, body });
      if (violation?.blocked) {
        return Promise.reject(new EgressBlockedError(violation));
      }
      return rawFetch.call(globalThis, input, init);
    };
    globalThis.fetch = wrappedFetch;
  }

  // 2. Intercept navigator.sendBeacon
  if (rawSendBeacon && typeof navigator !== "undefined") {
    wrappedSendBeacon = function guardedSendBeacon(
      url: string | URL,
      data?: BodyInit | null
    ): boolean {
      const violation = callbacks.evaluate({ channel: "beacon", url, body: data });
      if (violation?.blocked) {
        return false;
      }
      return rawSendBeacon.call(navigator, url, data);
    };
    try {
      Object.defineProperty(navigator, "sendBeacon", {
        value: wrappedSendBeacon,
        configurable: true,
        writable: true,
      });
    } catch {
      // Some environments lock navigator properties
    }
  }

  // 3. Intercept XMLHttpRequest
  const xhrMeta = new WeakMap<XMLHttpRequest, { url: string | URL; headers: Record<string, string> }>();
  if (rawXhrOpen && rawXhrSend && rawXhrSetHeader) {
    wrappedXhrOpen = function guardedXhrOpen(
      this: XMLHttpRequest,
      method: string,
      url: string | URL,
      async = true,
      username?: string | null,
      password?: string | null
    ): void {
      xhrMeta.set(this, { url, headers: {} });
      return (rawXhrOpen as (...args: unknown[]) => void).call(
        this,
        method,
        url,
        async,
        username ?? null,
        password ?? null
      );
    } as typeof XMLHttpRequest.prototype.open;

    wrappedXhrSetHeader = function guardedXhrSetHeader(
      this: XMLHttpRequest,
      name: string,
      value: string
    ): void {
      const meta = xhrMeta.get(this);
      if (meta) {
        meta.headers[name] = value;
      }
      return rawXhrSetHeader.call(this, name, value);
    };

    wrappedXhrSend = function guardedXhrSend(
      this: XMLHttpRequest,
      body?: Document | XMLHttpRequestBodyInit | null
    ): void {
      const meta = xhrMeta.get(this);
      if (meta) {
        const violation = callbacks.evaluate({
          channel: "xhr",
          url: meta.url,
          headers: meta.headers,
          body,
        });
        if (violation?.blocked) {
          throw new EgressBlockedError(violation);
        }
      }
      return rawXhrSend.call(this, body);
    };

    XMLHttpRequest.prototype.open = wrappedXhrOpen;
    XMLHttpRequest.prototype.setRequestHeader = wrappedXhrSetHeader;
    XMLHttpRequest.prototype.send = wrappedXhrSend;
  }

  // 4. Intercept WebSocket
  if (rawWebSocket) {
    const GuardedWebSocket = new Proxy(rawWebSocket, {
      construct(target, args: [string | URL, (string | string[])?], newTarget) {
        const url = args[0];
        const violation = callbacks.evaluate({ channel: "websocket", url });
        if (violation?.blocked) {
          throw new EgressBlockedError(violation);
        }
        return Reflect.construct(target, args, newTarget);
      },
    });
    wrappedWebSocket = GuardedWebSocket;
    globalThis.WebSocket = wrappedWebSocket;
  }

  // 5. Intercept dynamic DOM script/img/iframe/link injections
  let observer: MutationObserver | null = null;
  const inspectElement = (el: Element) => {
    const spec = DOM_CHANNEL_MAP[el.tagName];
    if (!spec) return;
    const rawAttr = el.getAttribute(spec.attr);
    if (!rawAttr) return;
    const violation = callbacks.evaluate({ channel: spec.channel, url: rawAttr });
    if (violation?.blocked) {
      el.removeAttribute(spec.attr);
      if (spec.channel === "dom-script" || spec.channel === "dom-iframe") {
        el.remove();
      }
    }
  };

  if (options.guardDom && typeof MutationObserver === "function" && typeof document !== "undefined" && document.documentElement) {
    observer = new MutationObserver((mutations) => {
      for (const mutation of mutations) {
        if (mutation.type === "attributes" && mutation.target instanceof Element) {
          inspectElement(mutation.target);
        } else if (mutation.type === "childList") {
          mutation.addedNodes.forEach((node) => {
            if (node instanceof Element) {
              inspectElement(node);
              node.querySelectorAll("script[src],img[src],iframe[src],link[href]").forEach(inspectElement);
            }
          });
        }
      }
    });

    observer.observe(document.documentElement, {
      childList: true,
      subtree: true,
      attributes: true,
      attributeFilter: ["src", "href"],
    });
  }

  function checkIntegrity(): EgressViolation[] {
    const findings: EgressViolation[] = [];
    if (wrappedFetch && globalThis.fetch !== wrappedFetch) {
      findings.push(callbacks.reportTamper("window.fetch"));
      globalThis.fetch = wrappedFetch;
    }
    if (wrappedSendBeacon && typeof navigator !== "undefined" && navigator.sendBeacon !== wrappedSendBeacon) {
      findings.push(callbacks.reportTamper("navigator.sendBeacon"));
      try {
        Object.defineProperty(navigator, "sendBeacon", {
          value: wrappedSendBeacon,
          configurable: true,
          writable: true,
        });
      } catch {
        // ignore
      }
    }
    if (wrappedXhrOpen && XMLHttpRequest.prototype.open !== wrappedXhrOpen) {
      findings.push(callbacks.reportTamper("XMLHttpRequest.prototype.open"));
      XMLHttpRequest.prototype.open = wrappedXhrOpen;
    }
    if (wrappedXhrSend && XMLHttpRequest.prototype.send !== wrappedXhrSend) {
      findings.push(callbacks.reportTamper("XMLHttpRequest.prototype.send"));
      XMLHttpRequest.prototype.send = wrappedXhrSend;
    }
    if (wrappedWebSocket && globalThis.WebSocket !== wrappedWebSocket) {
      findings.push(callbacks.reportTamper("window.WebSocket"));
      globalThis.WebSocket = wrappedWebSocket;
    }
    return findings;
  }

  function destroy(): void {
    if (observer) {
      observer.disconnect();
      observer = null;
    }
    if (rawFetch && globalThis.fetch === wrappedFetch) {
      globalThis.fetch = rawFetch;
    }
    if (rawSendBeacon && typeof navigator !== "undefined" && navigator.sendBeacon === wrappedSendBeacon) {
      try {
        Object.defineProperty(navigator, "sendBeacon", {
          value: rawSendBeacon,
          configurable: true,
          writable: true,
        });
      } catch {
        // ignore
      }
    }
    if (rawXhrOpen && XMLHttpRequest.prototype.open === wrappedXhrOpen) {
      XMLHttpRequest.prototype.open = rawXhrOpen;
    }
    if (rawXhrSetHeader && XMLHttpRequest.prototype.setRequestHeader === wrappedXhrSetHeader) {
      XMLHttpRequest.prototype.setRequestHeader = rawXhrSetHeader;
    }
    if (rawXhrSend && XMLHttpRequest.prototype.send === wrappedXhrSend) {
      XMLHttpRequest.prototype.send = rawXhrSend;
    }
    if (rawWebSocket && globalThis.WebSocket === wrappedWebSocket) {
      globalThis.WebSocket = rawWebSocket;
    }
    if (activePristine === pristine) {
      activePristine = null;
    }
  }

  return {
    pristine,
    checkIntegrity,
    destroy,
  };
}
