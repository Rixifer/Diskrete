// `BASE_URL` subpath normalization matching `crates/bt-api/src/security.rs`.

export interface NormalizedBaseUrl {
  origin: string;
  basePath: string;
}

export function normalizeBaseUrl(raw?: string | null): NormalizedBaseUrl {
  const input = (raw ?? "").trim();
  if (!input || input === "/") {
    return { origin: "", basePath: "" };
  }

  if (input.includes("://")) {
    const parsed = new URL(input);
    if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
      throw new Error(`Invalid BASE_URL scheme '${parsed.protocol}': expected https or http`);
    }
    if (parsed.username || parsed.password || parsed.search || parsed.hash) {
      throw new Error("BASE_URL must not contain userinfo, query, or fragment");
    }
    const cleanPath = normalizePathPrefix(parsed.pathname);
    return {
      origin: parsed.origin.toLowerCase(),
      basePath: cleanPath,
    };
  }

  return {
    origin: "",
    basePath: normalizePathPrefix(input),
  };
}

export function normalizePathPrefix(rawPath: string): string {
  const trimmed = rawPath.trim().replace(/^\/+|\/+$/g, "");
  return trimmed ? `/${trimmed}` : "";
}

export function joinBaseUrl(base: NormalizedBaseUrl, routePath: string): string {
  const normalizedRoute = routePath.startsWith("/") ? routePath : `/${routePath}`;
  return `${base.origin}${base.basePath}${normalizedRoute}`;
}

export function buildWebSocketUrl(
  base: NormalizedBaseUrl,
  sinceRid: number,
  loc?: { protocol: string; host: string },
): string {
  const route = `/api/v1/ws?since_rid=${Math.max(0, Math.floor(sinceRid))}`;
  if (base.origin) {
    const parsed = new URL(base.origin);
    const wsProto = parsed.protocol === "https:" ? "wss:" : "ws:";
    return `${wsProto}//${parsed.host}${base.basePath}${route}`;
  }
  const activeLoc =
    loc ?? (typeof window !== "undefined" ? window.location : { protocol: "https:", host: "localhost" });
  const wsProto = activeLoc.protocol === "http:" ? "ws:" : "wss:";
  return `${wsProto}//${activeLoc.host}${base.basePath}${route}`;
}

export function detectDefaultBasePath(): string {
  if (typeof document !== "undefined") {
    const meta = document.querySelector('meta[name="bt-base-url"]');
    const content = meta?.getAttribute("content");
    if (content) {
      return normalizeBaseUrl(content).basePath;
    }
  }
  if (typeof import.meta !== "undefined" && import.meta.env?.BASE_URL) {
    const viteBase = import.meta.env.BASE_URL;
    if (viteBase !== "./" && viteBase !== "/") {
      return normalizePathPrefix(viteBase);
    }
  }
  return "";
}
