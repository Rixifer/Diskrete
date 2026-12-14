// Strict URL & stream URL sanitization rejecting dangerous schemes (`javascript:`, `data:`, `vbscript:`, `file:`).

const UNSAFE_SCHEME_PREFIXES = [
  "javascript:",
  "data:",
  "vbscript:",
  "file:",
  "blob:javascript:",
];

/**
 * Strips ASCII control characters & whitespace before scheme inspection so obfuscated
 * payloads like `java\nscript:alert(1)` or `\u0000javascript:` cannot slip past.
 */
function stripControlAndLeadingWhitespace(raw: string): string {
  let out = "";
  for (let i = 0; i < raw.length; i += 1) {
    const code = raw.charCodeAt(i);
    if (code <= 0x1f || code === 0x7f) {
      continue;
    }
    out += raw[i];
  }
  return out.trim();
}

/** Rejects dangerous URL schemes (`javascript:`, `data:`, `vbscript:`, `file:`) and protocol-relative redirects. */
export function isSafeHttpOrRelativeUrl(rawUrl: string | null | undefined): boolean {
  if (!rawUrl) return false;
  const cleaned = stripControlAndLeadingWhitespace(rawUrl);
  if (!cleaned) return false;

  const lower = cleaned.toLowerCase();
  for (const bad of UNSAFE_SCHEME_PREFIXES) {
    if (lower.startsWith(bad)) {
      return false;
    }
  }

  // Reject protocol-relative //evil.example and backslash /\evil.example, \\evil.example, \/evil.example redirects.
  if (cleaned.startsWith("//") || cleaned.startsWith("/\\") || cleaned.startsWith("\\")) {
    return false;
  }

  if (cleaned.startsWith("/")) {
    return true;
  }

  if (cleaned.includes(":")) {
    try {
      const parsed = new URL(cleaned);
      return parsed.protocol === "https:" || parsed.protocol === "http:";
    } catch {
      return false;
    }
  }
  return true;
}

/**
 * Validates that a stream URL resolves strictly to the daemon's `/api/v1/torrents/{id}/...` endpoint.
 *
 * When `allowResolvedAbsolute` is `true`, permits only desktop stream protocol origins
 * (`diskrete-stream://localhost`, `http(s)://diskrete-stream.localhost`) or an `https:` URL
 * pinned to `expectedOrigin` without embedded userinfo, query parameters, or fragments.
 */
export function sanitizeStreamUrl(
  rawUrl: string | null | undefined,
  allowResolvedAbsolute = false,
  expectedOrigin?: string,
): string | null {
  if (!rawUrl) return null;
  const cleaned = stripControlAndLeadingWhitespace(rawUrl);
  if (!cleaned) return null;

  const lower = cleaned.toLowerCase();
  for (const bad of UNSAFE_SCHEME_PREFIXES) {
    if (lower.startsWith(bad)) {
      return null;
    }
  }
  if (cleaned.startsWith("//") || cleaned.startsWith("/\\") || cleaned.startsWith("\\")) {
    return null;
  }

  const streamPath = /^\/api\/v1\/torrents\/\d+\/(?:stream\/\d+|files\/\d+\/stream)$/;
  const resolvedStreamPath = /(?:^|\/)api\/v1\/torrents\/\d+\/(?:stream\/\d+|files\/\d+\/stream)$/;
  if (cleaned.startsWith("/")) {
    return streamPath.test(cleaned) ? cleaned : null;
  }
  if (!allowResolvedAbsolute) return null;
  try {
    const parsed = new URL(cleaned);
    if (parsed.search || parsed.hash || parsed.username !== "" || parsed.password !== "") {
      return null;
    }
    if (parsed.protocol === "diskrete-stream:") {
      if (parsed.hostname !== "localhost" || parsed.port !== "" || !streamPath.test(parsed.pathname)) {
        return null;
      }
      return parsed.toString();
    }
    if (
      (parsed.protocol === "http:" || parsed.protocol === "https:") &&
      parsed.hostname === "diskrete-stream.localhost" &&
      parsed.port === "" &&
      streamPath.test(parsed.pathname)
    ) {
      return parsed.toString();
    }
    if (parsed.protocol === "https:") {
      if (!expectedOrigin) {
        return null;
      }
      const normalizedExpected = new URL(expectedOrigin).origin.toLowerCase();
      if (parsed.origin.toLowerCase() !== normalizedExpected) {
        return null;
      }
      return resolvedStreamPath.test(parsed.pathname) ? parsed.toString() : null;
    }
    return null;
  } catch {
    return null;
  }
}

/** Returns true if the input starts with a `magnet:?` URI scheme after trimming control chars. */
export function isSafeMagnetUri(raw: string): boolean {
  const cleaned = stripControlAndLeadingWhitespace(raw);
  return /^magnet:\?/i.test(cleaned);
}
