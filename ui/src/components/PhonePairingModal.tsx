import "../styles/phone-pairing.css";
import React, { useEffect, useId, useRef, useState } from "react";
import { formatSpkiFingerprint, parsePairingUrl } from "../security/pairing";
import type { RbacCapabilities } from "../security/rbac";
import type { ControlTransport } from "../transport/ControlTransport";
import type { QrPairingTicket, RbacScope, TokenMetadata } from "../types/api";
import { formatScopeLabel } from "../utils/format";
import { ModalDialog } from "./ModalDialog";
import { QrCodeSvg } from "./QrCodeSvg";

export interface PhonePairingModalProps {
  open: boolean;
  transport: ControlTransport;
  capabilities: RbacCapabilities;
  certSpkiSha256?: string;
  onClose: () => void;
}

const DEFAULT_PAIR_TTL_SEC = 120;

interface RoleDescriptor {
  scope: RbacScope;
  title: string;
  badge?: string;
  badgeTone?: "accent" | "warn";
  summary: string;
  permissions: string[];
}

const PAIRING_ROLES: RoleDescriptor[] = [
  {
    scope: "StandardRemote",
    title: "Standard Remote",
    badge: "Recommended",
    badgeTone: "accent",
    summary: "Add, pause, and manage transfers inside approved folders.",
    permissions: ["Queue & add", "Stream media", "Approved roots"],
  },
  {
    scope: "ReadOnly",
    title: "Read Only",
    summary: "Observe queue progress, speeds, and privacy health.",
    permissions: ["View queue", "Telemetry only"],
  },
  {
    scope: "StreamOnly",
    title: "Stream Only",
    summary: "Play media streams directly without queue or file edits.",
    permissions: ["Play streams", "No queue edits"],
  },
  {
    scope: "ArrAutomation",
    title: "Arr Automation",
    summary: "Headless *arr and qBittorrent API automation scope.",
    permissions: ["API queue", "Delete files", "Approved roots"],
  },
  {
    scope: "Admin",
    title: "Admin",
    badge: "Full control",
    badgeTone: "warn",
    summary: "Unrestricted daemon settings, pairing, tokens, and shutdown.",
    permissions: ["All settings", "Custom paths", "Tokens & QR"],
  },
];

function formatTokenExpiry(expiresAtMs?: number | null): string {
  if (expiresAtMs == null || !Number.isFinite(expiresAtMs)) {
    return "No expiration";
  }
  const diffMs = expiresAtMs - Date.now();
  if (diffMs <= 0) {
    return "Expired";
  }
  const totalMins = Math.ceil(diffMs / 60_000);
  if (totalMins < 60) {
    return `${totalMins}m left`;
  }
  const totalHours = Math.ceil(totalMins / 60);
  if (totalHours < 48) {
    return `${totalHours}h left`;
  }
  const days = Math.ceil(totalHours / 24);
  return `${days}d left`;
}

function renderFingerprintBytes(fingerprint: string): React.ReactNode {
  if (!fingerprint.includes(":")) {
    return fingerprint;
  }
  return fingerprint.split(":").map((byte, idx, arr) => (
    <span key={`${byte}-${idx}`} className="spki-byte">
      {byte}
      {idx < arr.length - 1 ? ":" : ""}
    </span>
  ));
}

const CloseIcon: React.FC = () => (
  <svg width="14" height="14" viewBox="0 0 14 14" fill="none" aria-hidden="true">
    <path
      d="M3.25 3.25L10.75 10.75M10.75 3.25L3.25 10.75"
      stroke="currentColor"
      strokeWidth="1.6"
      strokeLinecap="round"
    />
  </svg>
);

const CopyIcon: React.FC = () => (
  <svg width="13" height="13" viewBox="0 0 14 14" fill="none" aria-hidden="true">
    <rect
      x="4.5"
      y="4.5"
      width="7"
      height="7"
      rx="1.5"
      stroke="currentColor"
      strokeWidth="1.3"
    />
    <path
      d="M9.5 4.5V3.25C9.5 2.7 9.05 2.25 8.5 2.25H3.25C2.7 2.25 2.25 2.7 2.25 3.25V8.5C2.25 9.05 2.7 9.5 3.25 9.5H4.5"
      stroke="currentColor"
      strokeWidth="1.3"
      strokeLinecap="round"
    />
  </svg>
);

const CheckIcon: React.FC = () => (
  <svg width="13" height="13" viewBox="0 0 14 14" fill="none" aria-hidden="true">
    <path
      d="M2.75 7.25L5.5 10L11.25 4"
      stroke="currentColor"
      strokeWidth="1.6"
      strokeLinecap="round"
      strokeLinejoin="round"
    />
  </svg>
);

export const PhonePairingModal: React.FC<PhonePairingModalProps> = ({
  open,
  transport,
  capabilities,
  certSpkiSha256,
  onClose,
}) => {
  const [selectedScope, setSelectedScope] = useState<RbacScope>("StandardRemote");
  const [ticket, setTicket] = useState<QrPairingTicket | null>(null);
  const [selectedEndpointIdx, setSelectedEndpointIdx] = useState<number>(0);
  const [totalTtlSecs, setTotalTtlSecs] = useState<number>(DEFAULT_PAIR_TTL_SEC);
  const [remainingSecs, setRemainingSecs] = useState<number>(DEFAULT_PAIR_TTL_SEC);
  const [loadingQr, setLoadingQr] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const [tokens, setTokens] = useState<TokenMetadata[]>([]);
  const [mintedSecret, setMintedSecret] = useState<string | null>(null);
  const [mintScope, setMintScope] = useState<RbacScope>("StandardRemote");
  const [mintingToken, setMintingToken] = useState(false);
  const [copiedField, setCopiedField] = useState<"url" | "secret" | null>(null);
  const [copyStatusAnnouncement, setCopyStatusAnnouncement] = useState("");
  const copyTimerRef = useRef<number | null>(null);
  const lastAnnouncementRef = useRef("");
  const roleRefs = useRef<Array<HTMLButtonElement | null>>([]);
  const endpointTabRefs = useRef<Array<HTMLButtonElement | null>>([]);
  const titleId = useId();

  useEffect(() => {
    return () => {
      if (copyTimerRef.current !== null) {
        window.clearTimeout(copyTimerRef.current);
      }
    };
  }, []);

  const handleCopyText = async (field: "url" | "secret", text: string) => {
    const label = field === "url" ? "Copied pairing link" : "Copied access token";
    try {
      if (typeof navigator !== "undefined" && navigator.clipboard?.writeText) {
        await navigator.clipboard.writeText(text);
      }
      if (copyTimerRef.current !== null) {
        window.clearTimeout(copyTimerRef.current);
      }
      setCopiedField(field);
      const nextAnnouncement =
        label === lastAnnouncementRef.current ? `${label}\u00A0` : label;
      lastAnnouncementRef.current = nextAnnouncement;
      setCopyStatusAnnouncement(nextAnnouncement);
      copyTimerRef.current = window.setTimeout(() => {
        setCopiedField((cur) => (cur === field ? null : cur));
        setCopyStatusAnnouncement("");
      }, 2000);
    } catch {
      setCopyStatusAnnouncement("Copy failed");
    }
  };

  useEffect(() => {
    if (!open) {
      // Wipe sensitive ephemeral secrets, QR tickets, and copy state whenever modal closes.
      setMintedSecret(null);
      setTicket(null);
      setErrorMsg(null);
      setCopiedField(null);
      setCopyStatusAnnouncement("");
      setSelectedEndpointIdx(0);
      if (copyTimerRef.current !== null) {
        window.clearTimeout(copyTimerRef.current);
        copyTimerRef.current = null;
      }
      return;
    }
    if (!capabilities.canManageTokensAndQr) return;
    transport
      .listTokens()
      .then(setTokens)
      .catch(() => {
        // Non-fatal in case tokens endpoint isn't active yet
      });
  }, [open, capabilities.canManageTokensAndQr, transport]);

  useEffect(() => {
    if (!open || !ticket) return;
    const now = Date.now();
    const deadlineMs =
      ticket.expires_at_ms > 1_000_000_000_000 ? ticket.expires_at_ms : now + 120_000;
    const initialTotal = Math.max(1, Math.ceil((deadlineMs - now) / 1000));
    setTotalTtlSecs(initialTotal);

    const updateTick = () => {
      const left = Math.max(0, Math.ceil((deadlineMs - Date.now()) / 1000));
      setRemainingSecs(left);
    };
    updateTick();
    const timer = setInterval(updateTick, 1000);
    return () => clearInterval(timer);
  }, [open, ticket]);

  if (!open) {
    return null;
  }

  if (!capabilities.canManageTokensAndQr) {
    return (
      <ModalDialog
        open={open}
        labelledBy={titleId}
        onClose={onClose}
        cardClassName="modal-card phone-pairing-modal"
      >
        <div className="modal-header pairing-modal-header">
          <div>
            <span className="pairing-eyebrow">Remote Access Control</span>
            <h2 id={titleId}>Phone Pairing &amp; Access Tokens</h2>
          </div>
          <button
            type="button"
            className="modal-close-btn"
            onClick={onClose}
            aria-label="Close"
          >
            <CloseIcon />
          </button>
        </div>
        <div className="modal-body pairing-locked-body">
          <div role="alert" className="warn-banner">
            Admin sign-in is required to generate pairing codes or manage access tokens.
          </div>
        </div>
      </ModalDialog>
    );
  }

  const handleGenerateQr = async () => {
    setLoadingQr(true);
    setErrorMsg(null);
    try {
      const nextTicket = await transport.createPairQr({ scope: selectedScope });
      const parsed = parsePairingUrl(nextTicket.pairing_url);
      if (!parsed.ok || (certSpkiSha256 && parsed.value.fingerprintHex !== certSpkiSha256.toLowerCase())) {
        throw new Error("Pairing ticket URL or certificate fingerprint did not match this server.");
      }
      for (const ep of nextTicket.alternate_endpoints ?? []) {
        const parsedAlt = parsePairingUrl(ep.pairing_url);
        if (!parsedAlt.ok || (certSpkiSha256 && parsedAlt.value.fingerprintHex !== certSpkiSha256.toLowerCase())) {
          throw new Error("Alternate pairing endpoint URL or certificate fingerprint did not match this server.");
        }
      }
      setSelectedEndpointIdx(0);
      setTicket(nextTicket);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : "Failed to generate QR pairing ticket");
    } finally {
      setLoadingQr(false);
    }
  };

  const handleMintToken = async () => {
    setErrorMsg(null);
    setMintedSecret(null);
    setMintingToken(true);
    try {
      const cred = await transport.mintToken({
        scope: mintScope,
        is_cookie_session: false,
      });
      setMintedSecret(cred.raw_token);
      const list = await transport.listTokens();
      setTokens(list);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : "Failed to mint API token");
    } finally {
      setMintingToken(false);
    }
  };

  const handleRevokeToken = async (tokenId: string) => {
    try {
      await transport.revokeToken(tokenId);
      setTokens((prev) => prev.filter((t) => t.token_id !== tokenId));
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : "Failed to revoke token");
    }
  };

  const handleRoleKeyDown = (e: React.KeyboardEvent, idx: number) => {
    let nextIdx: number | null = null;
    if (e.key === "ArrowDown" || e.key === "ArrowRight") {
      nextIdx = (idx + 1) % PAIRING_ROLES.length;
    } else if (e.key === "ArrowUp" || e.key === "ArrowLeft") {
      nextIdx = (idx - 1 + PAIRING_ROLES.length) % PAIRING_ROLES.length;
    } else if (e.key === "Home") {
      nextIdx = 0;
    } else if (e.key === "End") {
      nextIdx = PAIRING_ROLES.length - 1;
    }
    if (nextIdx === null) return;
    e.preventDefault();
    const targetRole = PAIRING_ROLES[nextIdx];
    if (targetRole) {
      setSelectedScope(targetRole.scope);
      roleRefs.current[nextIdx]?.focus();
    }
  };

  const endpointChoices = ticket
    ? [
        { label: "Local LAN", pairing_url: ticket.pairing_url },
        ...(ticket.alternate_endpoints ?? []),
      ]
    : [];
  const activeUrl =
    (endpointChoices[selectedEndpointIdx] ?? endpointChoices[0])?.pairing_url ?? "";
  const parsedQr = activeUrl ? parsePairingUrl(activeUrl) : null;
  const displayFingerprint =
    parsedQr && parsedQr.ok
      ? parsedQr.value.formattedFingerprint
      : certSpkiSha256
        ? formatSpkiFingerprint(certSpkiSha256)
        : "Pending LAN TLS identity";

  const handleEndpointKeyDown = (e: React.KeyboardEvent, idx: number) => {
    if (endpointChoices.length <= 1) return;
    let nextIdx: number | null = null;
    if (e.key === "ArrowRight") {
      nextIdx = (idx + 1) % endpointChoices.length;
    } else if (e.key === "ArrowLeft") {
      nextIdx = (idx - 1 + endpointChoices.length) % endpointChoices.length;
    }
    if (nextIdx === null) return;
    e.preventDefault();
    setSelectedEndpointIdx(nextIdx);
    endpointTabRefs.current[nextIdx]?.focus();
  };

  const countdownRatio =
    totalTtlSecs > 0 ? Math.max(0, Math.min(100, (remainingSecs / totalTtlSecs) * 100)) : 0;
  const countdownTone =
    remainingSecs <= 0 ? "is-expired" : remainingSecs <= 30 ? "is-warning" : "is-live";
  const selectedMintRole =
    PAIRING_ROLES.find((r) => r.scope === mintScope) ?? PAIRING_ROLES[0];

  return (
    <ModalDialog
      open={open}
      labelledBy={titleId}
      onClose={onClose}
      cardClassName="modal-card modal-wide phone-pairing-modal"
      cardTestId="phone-pairing-modal"
    >
      <div className="modal-header pairing-modal-header">
        <div>
          <span className="pairing-eyebrow">Remote Pairing &amp; RBAC</span>
          <h2 id={titleId}>Phone Pairing &amp; Access Tokens</h2>
          <p className="muted-text">
            Create a 2-minute one-time QR link or revocable access token for your local network.
          </p>
        </div>
        <button
          type="button"
          className="modal-close-btn"
          onClick={onClose}
          aria-label="Close"
        >
          <CloseIcon />
        </button>
      </div>

      <span className="pairing-sr-only" role="status" aria-live="polite">
        {copyStatusAnnouncement}
      </span>

      <div className="modal-body pairing-modal-body">
        <div className="pairing-sections">
          <section className="pairing-section-card pairing-qr-pane" aria-label="Pair Phone via QR">
            <div className="pairing-section-head">
              <div className="pairing-section-title-row">
                <h3>Pair Phone via QR</h3>
                <span className="pairing-ttl-pill tabular-nums">120s one-time</span>
              </div>
              <p className="muted-text">
                Scan with your phone or open on another device on your local Wi-Fi.
              </p>
            </div>

            <div className="pairing-field-block">
              <span className="pairing-field-label" id={`${titleId}-scope-label`}>
                Device Access Level
              </span>
              <div
                className="pairing-role-grid"
                role="radiogroup"
                aria-labelledby={`${titleId}-scope-label`}
                aria-label="QR Pairing Scope"
              >
                {PAIRING_ROLES.map((role, idx) => {
                  const isSelected = selectedScope === role.scope;
                  return (
                    <button
                      key={role.scope}
                      ref={(el) => {
                        roleRefs.current[idx] = el;
                      }}
                      type="button"
                      role="radio"
                      aria-checked={isSelected}
                      tabIndex={isSelected ? 0 : -1}
                      className={`pairing-role-card${isSelected ? " is-selected" : ""}`}
                      onClick={() => setSelectedScope(role.scope)}
                      onKeyDown={(e) => handleRoleKeyDown(e, idx)}
                    >
                      <span className="pairing-role-radio" aria-hidden="true" />
                      <span className="pairing-role-content">
                        <span className="pairing-role-top">
                          <span className="pairing-role-title">{role.title}</span>
                          {role.badge && (
                            <span
                              className={`pairing-role-tag${
                                role.badgeTone === "warn" ? " is-warn" : ""
                              }`}
                            >
                              {role.badge}
                            </span>
                          )}
                        </span>
                        <span className="pairing-role-desc">{role.summary}</span>
                      </span>
                    </button>
                  );
                })}
              </div>
            </div>

            <button
              type="button"
              className="btn-primary pairing-generate-btn"
              disabled={loadingQr}
              onClick={() => void handleGenerateQr()}
              data-testid="generate-qr-btn"
            >
              {loadingQr ? "Creating QR..." : "Generate Pairing QR"}
            </button>

            {ticket ? (
              <div className="qr-ticket-box" data-testid="qr-ticket-box">
                {endpointChoices.length > 1 && (
                  <div
                    className="pairing-endpoint-tabs"
                    role="tablist"
                    aria-label="Pairing Network Endpoint"
                  >
                    {endpointChoices.map((ep, idx) => {
                      const isActive = selectedEndpointIdx === idx;
                      return (
                        <button
                          key={`${ep.label}-${idx}`}
                          ref={(el) => {
                            endpointTabRefs.current[idx] = el;
                          }}
                          type="button"
                          role="tab"
                          aria-selected={isActive}
                          tabIndex={isActive ? 0 : -1}
                          className={`pairing-endpoint-tab${isActive ? " is-active" : ""}`}
                          data-testid={`qr-endpoint-tab-${idx}`}
                          onClick={() => setSelectedEndpointIdx(idx)}
                          onKeyDown={(e) => handleEndpointKeyDown(e, idx)}
                        >
                          {ep.label}
                        </button>
                      );
                    })}
                  </div>
                )}

                <div className="qr-focus-stage">
                  <div className="qr-bezel">
                    <div className="qr-quiet-plate">
                      <QrCodeSvg value={activeUrl} size={184} label="LAN HTTPS Pairing QR Code" />
                    </div>
                  </div>

                  <div className={`qr-countdown-card ${countdownTone}`}>
                    <div className="qr-countdown tabular-nums" data-testid="qr-countdown">
                      {remainingSecs > 0 ? (
                        <span className="qr-countdown-line">
                          <span className="qr-status-dot" aria-hidden="true" />
                          <span>
                            Expires in <strong>{remainingSecs}s</strong> ·{" "}
                            {formatScopeLabel(ticket.scope)}
                          </span>
                        </span>
                      ) : (
                        <span className="qr-countdown-line error-text">
                          <span className="qr-status-dot" aria-hidden="true" />
                          <span>Pairing link expired. Generate a new QR code.</span>
                        </span>
                      )}
                    </div>
                    <div className="qr-countdown-track" aria-hidden="true">
                      <div
                        className="qr-countdown-fill"
                        style={{ width: `${countdownRatio}%` }}
                      />
                    </div>
                  </div>
                </div>

                <div className="qr-meta-well">
                  <div className="kv-row">
                    <span className="kv-key">Security Fingerprint (SHA-256)</span>
                    <code className="kv-val spki-fp-wrap" data-testid="qr-spki-fingerprint">
                      {renderFingerprintBytes(displayFingerprint)}
                    </code>
                  </div>
                  <div className="kv-row">
                    <div className="kv-row-head">
                      <span className="kv-key">Pairing Link</span>
                      <button
                        type="button"
                        className={`btn-xs pairing-copy-btn${
                          copiedField === "url" ? " is-copied" : ""
                        }`}
                        aria-label="Copy pairing link"
                        onClick={() => void handleCopyText("url", activeUrl)}
                      >
                        {copiedField === "url" ? <CheckIcon /> : <CopyIcon />}
                        <span>{copiedField === "url" ? "Copied" : "Copy"}</span>
                      </button>
                    </div>
                    <code className="kv-val mono-wrap pairing-url-well" data-testid="qr-active-pairing-url">
                      {activeUrl}
                    </code>
                  </div>
                </div>
              </div>
            ) : (
              <div className="qr-empty-focus">
                <div className="qr-empty-reticle" aria-hidden="true">
                  <svg width="42" height="42" viewBox="0 0 42 42" fill="none">
                    <rect
                      x="5"
                      y="5"
                      width="11"
                      height="11"
                      rx="2"
                      stroke="currentColor"
                      strokeWidth="1.5"
                    />
                    <rect
                      x="26"
                      y="5"
                      width="11"
                      height="11"
                      rx="2"
                      stroke="currentColor"
                      strokeWidth="1.5"
                    />
                    <rect
                      x="5"
                      y="26"
                      width="11"
                      height="11"
                      rx="2"
                      stroke="currentColor"
                      strokeWidth="1.5"
                    />
                    <path
                      d="M26 26H31V31M36 26V36H26"
                      stroke="currentColor"
                      strokeWidth="1.5"
                      strokeLinecap="round"
                    />
                  </svg>
                </div>
                <p className="qr-empty-title">Ready to issue a LAN pairing ticket</p>
                <p className="qr-empty-desc">
                  Choose an access role above and click Generate Pairing QR to mint a short-lived pinned code.
                </p>
                {certSpkiSha256 && (
                  <div className="qr-empty-pin">
                    <span className="kv-key">Server SPKI Pin</span>
                    <code className="kv-val spki-fp-wrap">
                      {renderFingerprintBytes(displayFingerprint)}
                    </code>
                  </div>
                )}
              </div>
            )}
          </section>

          <section className="pairing-section-card tokens-pane" aria-label="Access Tokens">
            <div className="pairing-section-head">
              <div className="pairing-section-title-row">
                <h3>Access Tokens</h3>
                <span className="pairing-token-count tabular-nums">
                  {tokens.length} active
                </span>
              </div>
              <p className="muted-text">
                Create revocable tokens for scripts, CLI tools, or manual sign-in.
              </p>
            </div>

            <div className="token-mint-panel">
              <div className="inline-add-row pairing-token-controls">
                <select
                  aria-label="New Token Scope"
                  value={mintScope}
                  onChange={(e) => setMintScope(e.target.value as RbacScope)}
                >
                  <option value="StandardRemote">Standard Remote, approved folders only</option>
                  <option value="ReadOnly">Read Only, view status</option>
                  <option value="StreamOnly">Stream Only, play media</option>
                  <option value="ArrAutomation">Arr Automation, *arr &amp; qBt API</option>
                  <option value="Admin">Admin, full control</option>
                </select>
                <button
                  type="button"
                  className="btn-compact pairing-create-token-btn"
                  disabled={mintingToken}
                  onClick={() => void handleMintToken()}
                >
                  {mintingToken ? "Creating..." : "Create Token"}
                </button>
              </div>
              {selectedMintRole && (
                <div className="token-scope-preview">
                  <span className="token-scope-summary">{selectedMintRole.summary}</span>
                  <div className="token-perm-chips">
                    {selectedMintRole.permissions.map((perm) => (
                      <span key={perm} className="token-perm-chip">
                        {perm}
                      </span>
                    ))}
                  </div>
                </div>
              )}
            </div>

            {mintedSecret && (
              <div
                role="status"
                className="success-banner minted-secret-banner"
                data-testid="minted-token-secret"
              >
                <div className="kv-row-head">
                  <strong>Copy token now (shown once)</strong>
                  <button
                    type="button"
                    className={`btn-xs pairing-copy-btn${
                      copiedField === "secret" ? " is-copied" : ""
                    }`}
                    aria-label="Copy minted token"
                    onClick={() => void handleCopyText("secret", mintedSecret)}
                  >
                    {copiedField === "secret" ? <CheckIcon /> : <CopyIcon />}
                    <span>{copiedField === "secret" ? "Copied" : "Copy"}</span>
                  </button>
                </div>
                <code className="mono-wrap pairing-secret-well">{mintedSecret}</code>
              </div>
            )}

            <div className="token-list-wrap">
              <div className="token-list-header">
                <span className="kv-key">Issued Credentials</span>
                <span className="token-list-hint">Revoke takes effect immediately</span>
              </div>
              <ul className="token-list">
                {tokens.length === 0 ? (
                  <li className="token-empty-row muted-text">No active tokens yet.</li>
                ) : (
                  tokens.map((t) => (
                    <li key={t.token_id} className="token-row">
                      <div className="token-row-main">
                        <div className="token-row-id-line">
                          <code className="token-id-code">{t.token_id}</code>
                          <span className="badge badge-scope">{formatScopeLabel(t.scope)}</span>
                        </div>
                        <div className="token-row-meta tabular-nums">
                          <span>{t.is_cookie_session ? "Browser session" : "Bearer token"}</span>
                          <span className="token-meta-sep" aria-hidden="true">
                            ·
                          </span>
                          <span>{formatTokenExpiry(t.expires_at_ms)}</span>
                        </div>
                      </div>
                      <button
                        type="button"
                        className="btn-xs btn-danger token-revoke-btn"
                        onClick={() => void handleRevokeToken(t.token_id)}
                      >
                        Revoke
                      </button>
                    </li>
                  ))
                )}
              </ul>
            </div>
          </section>
        </div>

        {errorMsg && (
          <div role="alert" className="error-banner pairing-error-banner">
            {errorMsg}
          </div>
        )}
      </div>
    </ModalDialog>
  );
};
