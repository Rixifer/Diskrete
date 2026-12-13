import React, { useEffect, useRef, useState } from "react";
import "../styles/pair-intake.css";
import { parsePairingUrl, scrubPairingFragmentFromHistory, type ParsedPairingUrl } from "../security/pairing";
import type { AccentPaletteId, WorkspaceThemeId } from "../state/uiPreferences";
import type { ControlTransport } from "../transport/ControlTransport";
import type { IssuedCredential, RbacScope } from "../types/api";
import { BrandWordmark, useBrandAnimationLatch } from "./BrandLogo";

export interface PairIntakeScreenProps {
  transport: ControlTransport;
  initialLocationHref?: string;
  theme?: WorkspaceThemeId;
  accent?: AccentPaletteId;
  onAuthenticated: (cred: IssuedCredential | { bearerToken: string; scope: RbacScope }) => void;
}

type AuthMethod = "qr" | "password" | "token";

const AUTH_SUBTITLES: Record<AuthMethod, string> = {
  qr: "Paste the pairing link from your desktop app and confirm the security fingerprint matches before connecting.",
  password: "Sign in with your Diskrete remote access password.",
  token: "Connect using a revocable access token created on your desktop app.",
};

const AUTH_METHOD_LABELS: Record<AuthMethod, string> = {
  password: "Back to Password",
  qr: "QR Pairing URL",
  token: "Bearer Token",
};

function isPairingHref(href: string): boolean {
  try {
    const u = new URL(href);
    return (
      u.pathname.replace(/\/+$/, "").endsWith("/pair") ||
      u.searchParams.has("fp") ||
      u.hash.length > 1
    );
  } catch {
    return false;
  }
}

export const PairIntakeScreen: React.FC<PairIntakeScreenProps> = ({
  transport,
  initialLocationHref,
  theme = "obsidian",
  accent = "gold",
  onAuthenticated,
}) => {
  const [authTab, setAuthTab] = useState<AuthMethod>(() => {
    const href =
      initialLocationHref ?? (typeof window !== "undefined" ? window.location.href : "");
    return href && isPairingHref(href) ? "qr" : "password";
  });
  const [showPassword, setShowPassword] = useState(false);
  const [showToken, setShowToken] = useState(false);
  const { isAnimating: isBrandAnimating, triggerAnimation: triggerBrandAnimation } =
    useBrandAnimationLatch();
  const [rawPairingUrl, setRawPairingUrl] = useState("");
  const [parsedPairing, setParsedPairing] = useState<Omit<ParsedPairingUrl, "code"> | null>(null);
  const pendingPairSecretRef = useRef<{ origin: string; endpointUrl: string; code: string } | null>(
    null,
  );
  const [fragmentScrubbed, setFragmentScrubbed] = useState(false);

  const [password, setPassword] = useState("");
  const [bearerInput, setBearerInput] = useState("");
  const [bearerScope, setBearerScope] = useState<RbacScope>("StandardRemote");
  const [submitting, setSubmitting] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const checkSameOriginPairing = (origin: string): boolean => {
    let expectedOrigin: string | null = null;
    if (typeof window !== "undefined" && window.location.protocol === "https:") {
      expectedOrigin = window.location.origin.toLowerCase();
    } else if (initialLocationHref) {
      try {
        expectedOrigin = new URL(initialLocationHref).origin.toLowerCase();
      } catch {
        expectedOrigin = null;
      }
    }
    return expectedOrigin === null || origin.toLowerCase() === expectedOrigin;
  };

  useEffect(() => {
    const href =
      initialLocationHref ?? (typeof window !== "undefined" ? window.location.href : "");
    if (!href) return;

    let hrefWithoutHash = href;
    try {
      const u = new URL(href);
      const looksLikePairUrl =
        u.pathname.replace(/\/+$/, "").endsWith("/pair") ||
        u.searchParams.has("fp") ||
        u.hash.length > 1;
      if (!looksLikePairUrl) return;
      setAuthTab("qr");
      u.hash = "";
      hrefWithoutHash = u.toString();
    } catch {
      return;
    }

    // Never keep the plaintext `#<code>` secret in the DOM input value.
    setRawPairingUrl(hrefWithoutHash);
    const result = parsePairingUrl(href);
    if (typeof window !== "undefined" && window.location.hash) {
      const scrubbed = scrubPairingFragmentFromHistory(window.location);
      setFragmentScrubbed(scrubbed);
    }

    if (result.ok) {
      if (!checkSameOriginPairing(result.value.origin)) {
        pendingPairSecretRef.current = null;
        setParsedPairing(null);
        setErrorMsg("Cross-origin pairing links are blocked; open pairing on this host directly.");
        return;
      }
      pendingPairSecretRef.current = {
        origin: result.value.origin,
        endpointUrl: result.value.endpointUrl,
        code: result.value.code,
      };
      const { code: _secret, ...safeMetadata } = result.value;
      setParsedPairing(safeMetadata);
      setErrorMsg(null);
    } else {
      pendingPairSecretRef.current = null;
      setParsedPairing(null);
      setErrorMsg(result.error);
    }
  }, [initialLocationHref]);

  const handleParseInput = (nextVal: string) => {
    pendingPairSecretRef.current = null;
    setRawPairingUrl(nextVal);
    if (!nextVal.trim()) {
      setParsedPairing(null);
      setErrorMsg(null);
      return;
    }
    const res = parsePairingUrl(nextVal);
    if (res.ok) {
      if (!checkSameOriginPairing(res.value.origin)) {
        setParsedPairing(null);
        setErrorMsg("Cross-origin pairing links are blocked; open pairing on this host directly.");
        return;
      }
      const { code: _secret, ...safeMetadata } = res.value;
      setParsedPairing(safeMetadata);
      setErrorMsg(null);
    } else {
      setParsedPairing(null);
      setErrorMsg(res.error);
    }
  };

  const handleExchangePair = async (e: React.FormEvent) => {
    e.preventDefault();
    const res = parsePairingUrl(rawPairingUrl);
    const pending = pendingPairSecretRef.current;

    let exchangeOrigin: string;
    let exchangeEndpoint: string;
    let exchangeCode: string;

    if (res.ok) {
      exchangeOrigin = res.value.origin;
      exchangeEndpoint = res.value.endpointUrl;
      exchangeCode = res.value.code;
      const { code: _secret, ...safeMetadata } = res.value;
      setParsedPairing(safeMetadata);
    } else if (pending && parsedPairing && rawPairingUrl.startsWith(parsedPairing.origin)) {
      exchangeOrigin = pending.origin;
      exchangeEndpoint = pending.endpointUrl;
      exchangeCode = pending.code;
    } else {
      setParsedPairing(null);
      setErrorMsg(res.error);
      return;
    }

    if (!checkSameOriginPairing(exchangeOrigin)) {
      pendingPairSecretRef.current = null;
      setParsedPairing(null);
      setRawPairingUrl("");
      setErrorMsg("Cross-origin pairing links are blocked; open pairing on this host directly.");
      return;
    }

    // Scrub plaintext `#<code>` from both React state/DOM input and memory ref before network call.
    pendingPairSecretRef.current = null;
    setRawPairingUrl("");
    setSubmitting(true);
    setErrorMsg(null);
    try {
      const cred = await transport.pair({ code: exchangeCode }, exchangeEndpoint);
      onAuthenticated(cred);
    } catch (err) {
      setErrorMsg(
        err instanceof Error ? err.message : "Pairing failed (code invalid, expired, or rejected).",
      );
    } finally {
      setSubmitting(false);
    }
  };

  const handlePasswordLogin = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!password) {
      setErrorMsg("Enter your remote access password.");
      return;
    }
    setSubmitting(true);
    setErrorMsg(null);
    try {
      const cred = await transport.login({ password });
      setPassword("");
      onAuthenticated(cred);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : "Authentication failed.");
    } finally {
      setSubmitting(false);
    }
  };

  const handleBearerConnect = (e: React.FormEvent) => {
    e.preventDefault();
    const trimmed = bearerInput.trim();
    if (!trimmed) {
      setErrorMsg("Paste an access token to connect.");
      return;
    }
    const cred = { bearerToken: trimmed, scope: bearerScope };
    transport.setCredentials(cred);
    setBearerInput("");
    onAuthenticated(cred);
  };

  return (
    <main
      className="pair-intake-shell"
      data-testid="pair-intake-screen"
      data-theme={theme}
      data-accent={accent}
    >
      <div className="pair-intake-card">
        <div className="pair-brand pair-brand-centered">
          <h1
            className="pair-wordmark"
            aria-label="Diskrete Remote"
            onClick={triggerBrandAnimation}
            onMouseEnter={triggerBrandAnimation}
          >
            <BrandWordmark animating={isBrandAnimating} tailClassName="pair-wordmark-tail" />
          </h1>
          <div className="pair-remote-row">
            <span className="pair-remote-pill" aria-hidden="true">
              Remote
            </span>
          </div>
          <p className="muted-text pair-subtitle">{AUTH_SUBTITLES[authTab]}</p>
        </div>

        {fragmentScrubbed && (
          <div role="status" className="success-banner" data-testid="fragment-scrubbed-notice">
            One-time pairing code cleared from your browser address bar for safety.
          </div>
        )}

        {errorMsg && (
          <div role="alert" className="error-banner" data-testid="pair-error-banner">
            {errorMsg}
          </div>
        )}

        {authTab === "qr" && (
          <form onSubmit={(e) => void handleExchangePair(e)} className="pair-form">
            <label className="field-label">
              <span>Pairing link</span>
              <input
                type="text"
                aria-label="QR Pairing URL"
                value={rawPairingUrl}
                onChange={(e) => handleParseInput(e.target.value)}
                placeholder="Paste pairing link from desktop app"
              />
            </label>

            {parsedPairing && (
              <div className="spki-verify-box" data-testid="spki-verify-box">
                <div className="kv-row">
                  <span className="kv-key">Server address</span>
                  <code className="kv-val">{parsedPairing.origin}</code>
                </div>
                <div className="kv-row">
                  <span className="kv-key">Security fingerprint (SHA-256)</span>
                  <code className="kv-val spki-fp-wrap" data-testid="parsed-spki-fingerprint">
                    {parsedPairing.formattedFingerprint.split(":").map((byte, idx, arr) => (
                      <span key={idx} className="spki-byte">
                        {byte}
                        {idx < arr.length - 1 ? ":" : ""}
                      </span>
                    ))}
                  </code>
                </div>
              </div>
            )}

            <button
              type="submit"
              className="btn-primary"
              disabled={submitting}
              data-testid="redeem-pair-btn"
            >
              {submitting ? "Pairing..." : "Pair & Connect"}
            </button>
          </form>
        )}

        {authTab === "password" && (
          <form onSubmit={(e) => void handlePasswordLogin(e)} className="pair-form">
            <label className="field-label">
              <span>Remote password</span>
              <div className="pair-password-wrap">
                <input
                  type={showPassword ? "text" : "password"}
                  aria-label="Remote Password"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder="Enter password"
                  autoComplete="current-password"
                />
                <button
                  type="button"
                  className="pair-eye-btn"
                  aria-label={showPassword ? "Hide password" : "Show password"}
                  aria-pressed={showPassword}
                  onClick={() => setShowPassword((v) => !v)}
                >
                  <svg
                    width="16"
                    height="16"
                    viewBox="0 0 24 24"
                    fill="none"
                    stroke="currentColor"
                    strokeWidth="1.8"
                    strokeLinecap="round"
                    strokeLinejoin="round"
                    aria-hidden="true"
                  >
                    <path d="M2 12s3.5-6.5 10-6.5S22 12 22 12s-3.5 6.5-10 6.5S2 12 2 12z" />
                    <circle cx="12" cy="12" r="3" />
                    {showPassword && <path d="M4 20L20 4" />}
                  </svg>
                </button>
              </div>
            </label>
            <button type="submit" className="btn-primary" disabled={submitting}>
              {submitting ? "Signing in..." : "Sign In"}
            </button>
          </form>
        )}

        {authTab === "token" && (
          <form onSubmit={handleBearerConnect} className="pair-form">
            <label className="field-label">
              <span>Access token</span>
              <div className="pair-password-wrap">
                <input
                  type={showToken ? "text" : "password"}
                  aria-label="Bearer Token"
                  value={bearerInput}
                  onChange={(e) => setBearerInput(e.target.value)}
                  placeholder="Paste access token"
                />
                <button
                  type="button"
                  className="pair-eye-btn"
                  aria-label={showToken ? "Hide access token" : "Show access token"}
                  aria-pressed={showToken}
                  onClick={() => setShowToken((v) => !v)}
                >
                  <svg
                    width="16"
                    height="16"
                    viewBox="0 0 24 24"
                    fill="none"
                    stroke="currentColor"
                    strokeWidth="1.8"
                    strokeLinecap="round"
                    strokeLinejoin="round"
                    aria-hidden="true"
                  >
                    <path d="M2 12s3.5-6.5 10-6.5S22 12 22 12s-3.5 6.5-10 6.5S2 12 2 12z" />
                    <circle cx="12" cy="12" r="3" />
                    {showToken && <path d="M4 20L20 4" />}
                  </svg>
                </button>
              </div>
            </label>
            <label className="field-label">
              <span>Access level</span>
              <select
                aria-label="Token Scope"
                value={bearerScope}
                onChange={(e) => setBearerScope(e.target.value as RbacScope)}
              >
                <option value="StandardRemote">Standard Remote · add &amp; manage downloads</option>
                <option value="ReadOnly">Read Only · view status</option>
                <option value="StreamOnly">Stream Only · play media</option>
                <option value="Admin">Admin · full control</option>
              </select>
            </label>
            <button type="submit" className="btn-primary">
              Connect With Token
            </button>
          </form>
        )}

        <div className="pair-or-divider" aria-hidden="true">
          <span>Or connect with</span>
        </div>

        <div className="pair-alt-methods" aria-label="Alternative sign-in methods">
          {(["password", "qr", "token"] as const)
            .filter((method) => method !== authTab)
            .map((method) => (
              <button
                key={method}
                type="button"
                className="pair-alt-btn"
                data-testid={`switch-auth-${method}`}
                onClick={() => {
                  setAuthTab(method);
                  setErrorMsg(null);
                  setShowPassword(false);
                  setShowToken(false);
                }}
              >
                {AUTH_METHOD_LABELS[method]}
              </button>
            ))}
        </div>
      </div>
    </main>
  );
};
