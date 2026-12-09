// QR pairing intake parser (`https://<lan-ip>:<port>/pair?fp=<64hex>#<code>`) and fragment scrubbing.

export interface ParsedPairingUrl {
  origin: string;
  endpointUrl: string;
  fingerprintHex: string;
  formattedFingerprint: string;
  code: string;
}

export type ParsePairingResult =
  | { ok: true; value: ParsedPairingUrl }
  | { ok: false; error: string };

const HEX_64_RE = /^[0-9a-fA-F]{64}$/;

/** Formats a 64-character hex SPKI SHA-256 fingerprint as colon-separated uppercase pairs. */
export function formatSpkiFingerprint(fpHex: string): string {
  const normalized = fpHex.trim().toUpperCase();
  const pairs: string[] = [];
  for (let i = 0; i < normalized.length; i += 2) {
    pairs.push(normalized.slice(i, i + 2));
  }
  return pairs.join(":");
}

/**
 * Parses and validates an HTTPS `/pair?fp=<64hex>#<code>` pairing link from the desktop UI.
 * Rejects non-HTTPS links, embedded credentials, and missing/malformed SPKI fingerprints or codes.
 */
export function parsePairingUrl(rawInput: string): ParsePairingResult {
  const trimmed = rawInput.trim();
  if (!trimmed) {
    return { ok: false, error: "Paste a pairing link from your desktop app." };
  }

  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return { ok: false, error: "That does not look like a valid pairing link." };
  }

  if (parsed.protocol !== "https:") {
    return {
      ok: false,
      error: "Pairing links must start with https:// for a secure connection.",
    };
  }

  if (parsed.username || parsed.password) {
    return { ok: false, error: "Pairing link must not include a username or password." };
  }

  const cleanPath = parsed.pathname.replace(/\/+$/, "");
  if (!cleanPath.endsWith("/pair")) {
    return { ok: false, error: "Pairing link path must end with /pair." };
  }

  const fp = parsed.searchParams.get("fp")?.trim() ?? "";
  if (!HEX_64_RE.test(fp)) {
    return {
      ok: false,
      error: "Pairing link is missing a valid 64-character security fingerprint (?fp=...).",
    };
  }

  const rawHash = parsed.hash.startsWith("#") ? parsed.hash.slice(1) : parsed.hash;
  let code = rawHash;
  try {
    code = decodeURIComponent(rawHash);
  } catch {
    return { ok: false, error: "Pairing link is missing its one-time code (#code)." };
  }
  code = code.trim();

  if (!code || code.length > 256 || /\s/.test(code)) {
    return { ok: false, error: "Pairing link is missing its one-time code (#code)." };
  }

  const basePathPrefix = cleanPath.slice(0, cleanPath.length - "/pair".length);
  const endpointUrl = `${parsed.origin}${basePathPrefix}/pair`;

  return {
    ok: true,
    value: {
      origin: parsed.origin,
      endpointUrl,
      fingerprintHex: fp.toLowerCase(),
      formattedFingerprint: formatSpkiFingerprint(fp),
      code,
    },
  };
}

/**
 * Immediately strips the single-use `#<code>` fragment from `window.location` via
 * `history.replaceState` so secret pairing codes never linger in browser history.
 */
export function scrubPairingFragmentFromHistory(loc: Location = window.location): boolean {
  if (!loc.hash) {
    return false;
  }
  const cleanUrl = `${loc.pathname}${loc.search}`;
  try {
    window.history.replaceState(null, "", cleanUrl);
    return true;
  } catch {
    return false;
  }
}
