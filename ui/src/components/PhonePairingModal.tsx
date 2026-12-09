import React, { useEffect, useId, useState } from "react";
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
  const [remainingSecs, setRemainingSecs] = useState<number>(DEFAULT_PAIR_TTL_SEC);
  const [loadingQr, setLoadingQr] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const [tokens, setTokens] = useState<TokenMetadata[]>([]);
  const [mintedSecret, setMintedSecret] = useState<string | null>(null);
  const [mintScope, setMintScope] = useState<RbacScope>("StandardRemote");
  const [copiedField, setCopiedField] = useState<"url" | "secret" | null>(null);
  const titleId = useId();

  const handleCopyText = async (field: "url" | "secret", text: string) => {
    try {
      if (typeof navigator !== "undefined" && navigator.clipboard?.writeText) {
        await navigator.clipboard.writeText(text);
      }
      setCopiedField(field);
      window.setTimeout(() => {
        setCopiedField((cur) => (cur === field ? null : cur));
      }, 2000);
    } catch {
      // Clipboard API may be unavailable in restricted contexts.
    }
  };

  useEffect(() => {
    if (!open || !capabilities.canManageTokensAndQr) return;
    transport
      .listTokens()
      .then(setTokens)
      .catch(() => {
        // Non-fatal in case tokens endpoint isn't active yet
      });
  }, [open, capabilities.canManageTokensAndQr, transport]);

  useEffect(() => {
    if (!ticket) return;
    const now = Date.now();
    const deadlineMs =
      ticket.expires_at_ms > 1_000_000_000_000 ? ticket.expires_at_ms : now + 120_000;

    const updateTick = () => {
      const left = Math.max(0, Math.ceil((deadlineMs - Date.now()) / 1000));
      setRemainingSecs(left);
    };
    updateTick();
    const timer = setInterval(updateTick, 1000);
    return () => clearInterval(timer);
  }, [ticket]);

  if (!open) {
    return null;
  }

  if (!capabilities.canManageTokensAndQr) {
    return (
      <ModalDialog open={open} labelledBy={titleId} onClose={onClose}>
        <div className="modal-header">
          <h2 id={titleId}>Phone Pairing &amp; Access Tokens</h2>
          <button type="button" className="btn-xs btn-ghost" onClick={onClose} aria-label="Close">
            ✕
          </button>
        </div>
        <div className="modal-body">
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

  return (
    <ModalDialog
      open={open}
      labelledBy={titleId}
      onClose={onClose}
      cardTestId="phone-pairing-modal"
    >
      <div className="modal-header">
        <div>
          <h2 id={titleId}>Phone Pairing &amp; Access Tokens</h2>
          <p className="muted-text">
            Create a 2-minute one-time QR link or revocable access token for your local network.
          </p>
        </div>
        <button type="button" className="btn-xs btn-ghost" onClick={onClose} aria-label="Close">
          ✕
        </button>
      </div>

        <div className="modal-body pairing-sections">
          <section className="pairing-section-card pairing-qr-pane" aria-label="Pair Phone via QR">
            <div className="pairing-section-head">
              <h3>Pair Phone via QR</h3>
              <p className="muted-text">
                Scan with your phone or open on another device on your local Wi-Fi.
              </p>
            </div>

            <label className="field-label">
              <span>Device Access Level</span>
              <select
                aria-label="QR Pairing Scope"
                value={selectedScope}
                onChange={(e) => setSelectedScope(e.target.value as RbacScope)}
              >
                <option value="StandardRemote">
                  Standard Remote — add &amp; manage downloads (Recommended)
                </option>
                <option value="ReadOnly">Read Only — view status</option>
                <option value="StreamOnly">Stream Only — play media</option>
                <option value="ArrAutomation">Arr Automation — *arr &amp; qBt API</option>
                <option value="Admin">Admin — full control</option>
              </select>
            </label>

            <button
              type="button"
              className="btn-primary"
              disabled={loadingQr}
              onClick={() => void handleGenerateQr()}
              data-testid="generate-qr-btn"
            >
              {loadingQr ? "Creating QR..." : "Generate Pairing QR"}
            </button>

            {ticket && (
              <div className="qr-ticket-box" data-testid="qr-ticket-box">
                {endpointChoices.length > 1 && (
                  <div
                    className="inline-add-row"
                    role="tablist"
                    aria-label="Pairing Network Endpoint"
                  >
                    {endpointChoices.map((ep, idx) => (
                      <button
                        key={`${ep.label}-${idx}`}
                        type="button"
                        role="tab"
                        aria-selected={selectedEndpointIdx === idx}
                        className={selectedEndpointIdx === idx ? "btn-xs btn-primary" : "btn-xs btn-ghost"}
                        data-testid={`qr-endpoint-tab-${idx}`}
                        onClick={() => setSelectedEndpointIdx(idx)}
                      >
                        {ep.label}
                      </button>
                    ))}
                  </div>
                )}
                <QrCodeSvg value={activeUrl} size={196} label="LAN HTTPS Pairing QR Code" />
                <div className="qr-countdown" data-testid="qr-countdown">
                  {remainingSecs > 0 ? (
                    <span>
                      Expires in <strong>{remainingSecs}s</strong> ·{" "}
                      {formatScopeLabel(ticket.scope)}
                    </span>
                  ) : (
                    <span className="error-text">Pairing link expired — generate a new QR code.</span>
                  )}
                </div>
                <div className="kv-row">
                  <span className="kv-key">Security Fingerprint (SHA-256)</span>
                  <code className="kv-val spki-fp-wrap" data-testid="qr-spki-fingerprint">
                    {displayFingerprint.includes(":")
                      ? displayFingerprint.split(":").map((byte, idx, arr) => (
                          <span key={idx} className="spki-byte">
                            {byte}
                            {idx < arr.length - 1 ? ":" : ""}
                          </span>
                        ))
                      : displayFingerprint}
                  </code>
                </div>
                <div className="kv-row">
                  <div className="kv-row-head">
                    <span className="kv-key">Pairing Link</span>
                    <button
                      type="button"
                      className="btn-xs"
                      onClick={() => void handleCopyText("url", activeUrl)}
                    >
                      {copiedField === "url" ? "Copied" : "Copy"}
                    </button>
                  </div>
                  <code className="kv-val mono-wrap" data-testid="qr-active-pairing-url">
                    {activeUrl}
                  </code>
                </div>
              </div>
            )}
          </section>

          <section className="pairing-section-card tokens-pane" aria-label="Access Tokens">
            <div className="pairing-section-head">
              <h3>Access Tokens</h3>
              <p className="muted-text">
                Create revocable tokens for scripts, CLI tools, or manual sign-in.
              </p>
            </div>

            <div className="inline-add-row">
              <select
                aria-label="New Token Scope"
                value={mintScope}
                onChange={(e) => setMintScope(e.target.value as RbacScope)}
              >
                <option value="StandardRemote">Standard Remote — approved folders only</option>
                <option value="ReadOnly">Read Only — view status</option>
                <option value="StreamOnly">Stream Only — play media</option>
                <option value="ArrAutomation">Arr Automation — *arr &amp; qBt API</option>
                <option value="Admin">Admin — full control</option>
              </select>
              <button type="button" className="btn-compact" onClick={() => void handleMintToken()}>
                Create Token
              </button>
            </div>

            {mintedSecret && (
              <div role="status" className="success-banner minted-secret-banner" data-testid="minted-token-secret">
                <div className="kv-row-head">
                  <strong>Copy token now (shown once)</strong>
                  <button
                    type="button"
                    className="btn-xs"
                    onClick={() => void handleCopyText("secret", mintedSecret)}
                  >
                    {copiedField === "secret" ? "Copied" : "Copy"}
                  </button>
                </div>
                <code className="mono-wrap">{mintedSecret}</code>
              </div>
            )}

            <ul className="token-list">
              {tokens.length === 0 ? (
                <li className="muted-text">No active tokens yet.</li>
              ) : (
                tokens.map((t) => (
                  <li key={t.token_id} className="token-row">
                    <div>
                      <code>{t.token_id}</code>{" "}
                      <span className="badge badge-scope">{formatScopeLabel(t.scope)}</span>
                    </div>
                    <button
                      type="button"
                      className="btn-xs btn-danger"
                      onClick={() => void handleRevokeToken(t.token_id)}
                    >
                      Revoke
                    </button>
                  </li>
                ))
              )}
            </ul>
          </section>
        </div>

        {errorMsg && (
          <div role="alert" className="error-banner">
            {errorMsg}
          </div>
        )}
    </ModalDialog>
  );
};
