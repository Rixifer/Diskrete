import React, { useEffect, useId, useState } from "react";
import "../styles/first-run-wizard.css";
import type { RbacCapabilities } from "../security/rbac";
import { cloneSettings, validateSettingsDraft } from "../state/settingsStore";
import type { ControlTransport } from "../transport/ControlTransport";
import type { DetectedInterfaceInfo } from "../types/api";
import type {
  AppSettings,
  CompartmentMode,
  DnsPolicyMode,
  EncryptionPolicyMode,
  LeakSelfTestReport,
} from "../types/settings";
import { HelpTip } from "./HelpTip";
import { ModalDialog } from "./ModalDialog";

export interface FirstRunWizardProps {
  open: boolean;
  initialSettings: AppSettings;
  transport: ControlTransport;
  capabilities: RbacCapabilities;
  detectedInterfaces?: DetectedInterfaceInfo[];
  onRefreshInterfaces?: () => void;
  onApprovedRootAuthorized?: (root: string) => void;
  onApprovedRootsReplaced?: (roots: string[]) => void;
  onComplete: (nextSettings: AppSettings) => void;
  onRunLeakTest: (draftSettings: AppSettings) => Promise<LeakSelfTestReport>;
  onDismiss: () => void;
}

const STEP_META: Array<{ id: 1 | 2 | 3; label: string; subtitle: string }> = [
  {
    id: 1,
    label: "Network Route",
    subtitle: "Select how Diskrete routes torrent and tracker traffic.",
  },
  {
    id: 2,
    label: "Privacy & Obfuscation",
    subtitle: "Tune peer fingerprint stealth, obfuscation, and private-swarm lockdown.",
  },
  {
    id: 3,
    label: "Folders & Self-Test",
    subtitle: "Choose download confinement folders and verify your privacy posture.",
  },
];

const ROUTE_OPTIONS: Array<{
  mode: CompartmentMode;
  title: string;
  subtitle: string;
  badge?: { text: string; tone: "rec" | "warn" };
}> = [
  {
    mode: "vpn_interface",
    title: "VPN Adapter",
    subtitle: "Lock all downloads inside your VPN tunnel with fail-closed protection",
    badge: { text: "Recommended", tone: "rec" },
  },
  {
    mode: "socks5_proxy",
    title: "SOCKS5 Proxy",
    subtitle: "Send peer and tracker connections through a SOCKS5 endpoint",
  },
  {
    mode: "clearnet",
    title: "Direct Connection (No VPN)",
    subtitle: "Uses your ISP connection directly without leak protection",
    badge: { text: "Exposed", tone: "warn" },
  },
];

function summarizeDraftRoute(draft: AppSettings): string {
  switch (draft.compartmentMode) {
    case "vpn_interface":
      return `VPN Adapter · ${draft.vpnInterfaceName || "Not set"} · ${
        draft.strictKillSwitch ? "Kill-switch ON" : "Kill-switch OFF"
      }`;
    case "socks5_proxy":
      return `SOCKS5 · ${draft.socks5Host}:${draft.socks5Port}`;
    case "i2p_sam":
      return `I2P · ${draft.i2pSamEndpoint}`;
    case "clearnet":
      return "Direct Connection · Real IP visible";
  }
}

function formatDnsLabel(policy: DnsPolicyMode): string {
  switch (policy) {
    case "interface_dns_only":
      return "Tunnel DNS Only";
    case "bound_doh":
      return "Encrypted DoH";
    case "bound_dot":
      return "Encrypted DoT";
    case "proxy_remote_only":
      return "Proxy Remote DNS";
  }
}

function renderRouteIcon(mode: CompartmentMode): React.ReactNode {
  switch (mode) {
    case "vpn_interface":
      return (
        <svg viewBox="0 0 16 16" width="15" height="15" fill="none" aria-hidden="true">
          <path
            d="M8 1.75L3 3.75v4.1c0 3.05 2.13 5.58 5 6.4 2.87-.82 5-3.35 5-6.4v-4.1L8 1.75z"
            stroke="currentColor"
            strokeWidth="1.35"
            strokeLinejoin="round"
          />
          <path
            d="M6.1 8.1l1.3 1.3 2.6-2.7"
            stroke="currentColor"
            strokeWidth="1.35"
            strokeLinecap="round"
            strokeLinejoin="round"
          />
        </svg>
      );
    case "socks5_proxy":
      return (
        <svg viewBox="0 0 16 16" width="15" height="15" fill="none" aria-hidden="true">
          <circle cx="8" cy="8" r="5.5" stroke="currentColor" strokeWidth="1.3" />
          <ellipse cx="8" cy="8" rx="2.6" ry="5.5" stroke="currentColor" strokeWidth="1.2" />
          <path d="M2.8 8h10.4" stroke="currentColor" strokeWidth="1.2" />
        </svg>
      );
    case "clearnet":
      return (
        <svg viewBox="0 0 16 16" width="15" height="15" fill="none" aria-hidden="true">
          <path
            d="M8 2.3L14 13H2L8 2.3z"
            stroke="currentColor"
            strokeWidth="1.3"
            strokeLinejoin="round"
          />
          <path d="M8 6.4v3.1" stroke="currentColor" strokeWidth="1.35" strokeLinecap="round" />
          <circle cx="8" cy="11.3" r="0.7" fill="currentColor" />
        </svg>
      );
    case "i2p_sam":
      return null;
  }
}

export const FirstRunWizard: React.FC<FirstRunWizardProps> = ({
  open,
  initialSettings,
  transport,
  capabilities,
  detectedInterfaces = [],
  onRefreshInterfaces,
  onApprovedRootAuthorized,
  onApprovedRootsReplaced,
  onComplete,
  onRunLeakTest,
  onDismiss,
}) => {
  const [step, setStep] = useState<1 | 2 | 3>(1);
  const [draft, setDraft] = useState<AppSettings>(() => cloneSettings(initialSettings));
  const [dirtyInWizard, setDirtyInWizard] = useState(false);
  const [newRoot, setNewRoot] = useState("");
  const [saving, setSaving] = useState(false);
  const [testingLeak, setTestingLeak] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [leakReport, setLeakReport] = useState<LeakSelfTestReport | null>(null);
  const titleId = useId();
  const adapterListId = useId();
  const defaultSaveId = useId();
  const defaultSaveHelpId = useId();

  const sessionCtx = transport.getSessionContext();
  const isLocalDesktop = sessionCtx.isLocalIpc || sessionCtx.scope === "DesktopUi";
  const canPickLocalFolder = Boolean(transport.pickDirectory) && isLocalDesktop;
  const canRemoveLocalFolder = Boolean(transport.removeApprovedSaveRoot) && isLocalDesktop;

  useEffect(() => {
    if (!dirtyInWizard) {
      setDraft(cloneSettings(initialSettings));
    }
  }, [initialSettings, dirtyInWizard]);

  useEffect(() => {
    if (!open) {
      setDirtyInWizard(false);
    }
  }, [open]);

  if (!open) {
    return null;
  }

  const updateField = <K extends keyof AppSettings>(key: K, value: AppSettings[K]) => {
    setDirtyInWizard(true);
    setDraft((prev) => ({ ...prev, [key]: value }));
    setErrorMsg(null);
  };

  const applyRecommendedVpn = (ifName: string) => {
    setDirtyInWizard(true);
    setDraft((prev) => ({
      ...prev,
      compartmentMode: "vpn_interface",
      vpnInterfaceName: ifName,
      strictKillSwitch: true,
      suppressV6IfV4Only: true,
      dnsPolicy: "interface_dns_only",
    }));
    setErrorMsg(null);
  };

  const bestVpn = detectedInterfaces.find((iface) => iface.likely_vpn) ?? null;

  const handleAddRoot = () => {
    const cleaned = newRoot.trim();
    if (!cleaned) return;
    if (!draft.approvedSaveRoots.includes(cleaned)) {
      updateField("approvedSaveRoots", [...draft.approvedSaveRoots, cleaned]);
    }
    setNewRoot("");
  };

  const handleRemoveRoot = (root: string) => {
    const next = draft.approvedSaveRoots.filter((r) => r !== root);
    if (next.length > 0) {
      updateField("approvedSaveRoots", next);
    }
  };

  const handleTriggerWizardLeakTest = async () => {
    setErrorMsg(null);
    setTestingLeak(true);
    try {
      const rep = await onRunLeakTest(draft);
      setLeakReport(rep);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : "Leak self-test failed");
    } finally {
      setTestingLeak(false);
    }
  };

  const handlePickDefaultFolder = async () => {
    if (!transport.pickDirectory) return;
    setErrorMsg(null);
    try {
      const picked = await transport.pickDirectory();
      if (!picked) return;
      setDirtyInWizard(true);
      setDraft((prev) => ({
        ...prev,
        defaultSavePath: picked,
        approvedSaveRoots: prev.approvedSaveRoots.includes(picked)
          ? prev.approvedSaveRoots
          : [...prev.approvedSaveRoots, picked],
      }));
      onApprovedRootAuthorized?.(picked);
      if (!onApprovedRootAuthorized) {
        onRefreshInterfaces?.();
      }
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : "Failed to select download folder");
    }
  };

  const handlePickApprovedRoot = async () => {
    if (!transport.pickDirectory) return;
    setErrorMsg(null);
    try {
      const picked = await transport.pickDirectory();
      if (!picked) return;
      setDirtyInWizard(true);
      setDraft((prev) => ({
        ...prev,
        approvedSaveRoots: prev.approvedSaveRoots.includes(picked)
          ? prev.approvedSaveRoots
          : [...prev.approvedSaveRoots, picked],
      }));
      onApprovedRootAuthorized?.(picked);
      if (!onApprovedRootAuthorized) {
        onRefreshInterfaces?.();
      }
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : "Failed to authorize folder");
    }
  };

  const handleRemoveApprovedRootNative = async (root: string) => {
    if (!transport.removeApprovedSaveRoot) return;
    setErrorMsg(null);
    try {
      const updated = await transport.removeApprovedSaveRoot(root);
      if (!updated) return;
      setDraft((prev) => ({
        ...prev,
        approvedSaveRoots: [...updated],
        defaultSavePath: updated.includes(prev.defaultSavePath)
          ? prev.defaultSavePath
          : (updated[0] ?? prev.defaultSavePath),
      }));
      onApprovedRootsReplaced?.(updated);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : "Failed to remove approved folder");
    }
  };

  const handleApplyAndFinish = async () => {
    setSaving(true);
    setErrorMsg(null);
    try {
      if (capabilities.canManageAdminSettings) {
        const validationErrors = validateSettingsDraft(draft);
        if (validationErrors.length > 0) {
          setErrorMsg(validationErrors[0] ?? "Invalid network setup settings.");
          return;
        }
        const payload: Partial<AppSettings> = capabilities.canUseCustomSavePath
          ? draft
          : {
              compartmentMode: draft.compartmentMode,
              vpnInterfaceName: draft.vpnInterfaceName,
              strictKillSwitch: draft.strictKillSwitch,
              suppressV6IfV4Only: draft.suppressV6IfV4Only,
              addressFamily: draft.addressFamily,
              dnsPolicy: draft.dnsPolicy,
              dohOrDotEndpoints: draft.dohOrDotEndpoints,
              socks5Host: draft.socks5Host,
              socks5Port: draft.socks5Port,
              socks5Username: draft.socks5Username,
              socks5ProxyHostnames: draft.socks5ProxyHostnames,
              socks5UdpAssociate: draft.socks5UdpAssociate,
              socks5BindInterface: draft.socks5BindInterface,
              stealthMode: draft.stealthMode,
              encryptionPolicy: draft.encryptionPolicy,
              bep27PrivateLockdown: draft.bep27PrivateLockdown,
              vpnNatPmpEnabled: draft.vpnNatPmpEnabled,
              vpnNatPmpGateway: draft.vpnNatPmpGateway,
              defaultSavePath: draft.defaultSavePath,
              stagingDir: draft.stagingDir,
              preStartSpaceCheck: draft.preStartSpaceCheck,
              minFreeSpaceReserveMiB: draft.minFreeSpaceReserveMiB,
              autoTmmEnabled: draft.autoTmmEnabled,
            };
        await transport.updateAdminNetwork(payload);
      }
      onComplete(cloneSettings(draft));
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : "Failed to save privacy setup");
    } finally {
      setSaving(false);
    }
  };

  const currentStepMeta = STEP_META.find((s) => s.id === step) ?? {
    id: 1,
    label: "Network Route",
    subtitle: "Select how Diskrete routes torrent and tracker traffic.",
  };

  const renderDnsSelect = () => (
    <label className="field-label">
      <span className="field-label-head">
        <span>DNS Protection</span>
        <HelpTip
          topic="DNS Protection"
          summary="Looks up tracker addresses inside your tunnel instead of sending DNS requests through your normal ISP."
          whyItProtects="Prevents your ISP from seeing which trackers you contact."
        />
      </span>
      <select
        aria-label="Wizard DNS Policy"
        value={draft.dnsPolicy}
        onChange={(e) => updateField("dnsPolicy", e.target.value as DnsPolicyMode)}
      >
        <option value="interface_dns_only">Tunnel DNS Only (Recommended)</option>
        <option value="bound_doh">Encrypted DNS over HTTPS (DoH)</option>
        <option value="bound_dot">Encrypted DNS over TLS (DoT)</option>
        <option value="proxy_remote_only">Proxy Remote DNS Only</option>
      </select>
    </label>
  );

  const renderDohOrDotInput = () => {
    if (draft.dnsPolicy !== "bound_doh" && draft.dnsPolicy !== "bound_dot") {
      return null;
    }
    return (
      <label className="field-label">
        <span className="field-label-head">
          <span>Encrypted DNS Servers</span>
          <HelpTip
            topic="Encrypted DNS Servers"
            summary="Comma-separated DoH URLs or DoT endpoints queried inside your active route."
            recommended={
              draft.dnsPolicy === "bound_doh"
                ? "Enter one or more DoH endpoint URLs (for example, dns.example/dns-query)."
                : "Enter one or more DoT host:port endpoints (for example, dns.example:853)."
            }
          />
        </span>
        <input
          type="text"
          className="wizard-mono-input"
          aria-label="Encrypted DNS Servers"
          data-testid="wizard-doh-dot-endpoints"
          value={draft.dohOrDotEndpoints}
          onChange={(e) => updateField("dohOrDotEndpoints", e.target.value)}
          placeholder={
            draft.dnsPolicy === "bound_doh"
              ? "DoH endpoint URL"
              : "dns.example:853"
          }
          autoCorrect="off"
          autoCapitalize="none"
          spellCheck={false}
        />
      </label>
    );
  };

  return (
    <ModalDialog
      open={open}
      labelledBy={titleId}
      onClose={onDismiss}
      cardClassName="modal-card modal-wizard-b first-run-wizard-dialog"
      cardTestId="first-run-wizard"
    >
      <header className="wizard-hero-header">
        <nav className="wizard-progress-bars" aria-label="Wizard progress">
          {STEP_META.map((item) => (
            <button
              key={item.id}
              type="button"
              className={`wizard-progress-seg ${
                step === item.id ? "is-active" : step > item.id ? "is-completed" : ""
              }`}
              aria-label={`${item.id}. ${item.label}`}
              aria-current={step === item.id ? "step" : undefined}
              onClick={() => setStep(item.id)}
            >
              <span className="wizard-progress-track" aria-hidden="true">
                <span className="wizard-progress-fill" />
              </span>
            </button>
          ))}
        </nav>

        <div className="wizard-b-header">
          <div className="wizard-header-copy">
            <span className="wizard-eyebrow tabular-nums">
              Step {step} of 3 · {currentStepMeta.label}
            </span>
            <h2 id={titleId}>Privacy &amp; Network Setup</h2>
            <p className="wizard-b-sub">{currentStepMeta.subtitle}</p>
          </div>
          <button type="button" className="btn-xs wizard-skip-btn" onClick={onDismiss}>
            Skip for Now
          </button>
        </div>
      </header>

      <div className="modal-body wizard-scroll-body">
        {!capabilities.canManageAdminSettings && (
          <div className="warn-banner">
            You&apos;re signed in with restricted access. Network route settings require Admin access;
            you can review the current setup below.
          </div>
        )}

        {step === 1 && (
          <div
            className="wizard-radio-stack"
            role="radiogroup"
            aria-label="Network Route"
            data-testid="wizard-step-1"
          >
            {ROUTE_OPTIONS.map((opt, idx) => {
              const selected = draft.compartmentMode === opt.mode;
              const isDetectHealthy = Boolean(bestVpn);
              const needsRecommendedApply =
                Boolean(bestVpn) &&
                (draft.vpnInterfaceName !== bestVpn?.name || !draft.strictKillSwitch);

              return (
                <div
                  key={opt.mode}
                  style={{ "--stagger-index": idx } as React.CSSProperties}
                  className={`wizard-option-card wizard-stagger-card ${
                    selected ? "is-selected" : ""
                  } ${opt.mode === "clearnet" ? "is-exposed-option" : ""}`}
                >
                  <label className="wizard-opt-head">
                    <span className="wizard-opt-left">
                      <input
                        type="radio"
                        name="wizard-route"
                        value={opt.mode}
                        checked={selected}
                        onChange={() => updateField("compartmentMode", opt.mode)}
                        className="wizard-radio-input"
                      />
                      <span className="wizard-radio-circle" aria-hidden="true" />
                      <span className="wizard-opt-icon" aria-hidden="true">
                        {renderRouteIcon(opt.mode)}
                      </span>
                      <span className="wizard-opt-copy">
                        <span className="wizard-opt-title">{opt.title}</span>
                        <span className="wizard-opt-sub">{opt.subtitle}</span>
                      </span>
                    </span>
                    {opt.badge && (
                      <span
                        className={
                          opt.badge.tone === "rec" ? "wizard-badge-rec" : "wizard-badge-warn"
                        }
                      >
                        {opt.badge.text}
                      </span>
                    )}
                  </label>

                  {selected && (
                    <div className="wizard-opt-body">
                      {opt.mode === "vpn_interface" && (
                        <>
                          <div
                            className={`wizard-detect-strip ${isDetectHealthy ? "is-found" : "is-missing"}`}
                            data-testid="wizard-auto-detect-card"
                          >
                            <span className="wizard-detect-text">
                              <span className="wizard-detect-dot" aria-hidden="true" />
                              {bestVpn ? (
                                <span>
                                  Detected adapter: <code>{bestVpn.name}</code>
                                </span>
                              ) : detectedInterfaces.length > 0 ? (
                                `Found ${detectedInterfaces.length} adapter(s); none identified as a VPN tunnel.`
                              ) : (
                                "No active VPN adapter found yet."
                              )}
                            </span>
                            <span className="wizard-detect-actions">
                              {bestVpn && needsRecommendedApply && (
                                <button
                                  type="button"
                                  className="btn-xs btn-primary"
                                  onClick={() => applyRecommendedVpn(bestVpn.name)}
                                >
                                  Use {bestVpn.name}
                                </button>
                              )}
                              {onRefreshInterfaces && (
                                <button
                                  type="button"
                                  className="btn-xs"
                                  onClick={onRefreshInterfaces}
                                >
                                  Re-scan
                                </button>
                              )}
                            </span>
                          </div>

                          <div className="wizard-fields-2col">
                            <label className="field-label">
                              <span>VPN Interface Name</span>
                              <input
                                type="text"
                                className="wizard-mono-input"
                                aria-label="VPN Interface Name"
                                list={detectedInterfaces.length > 0 ? adapterListId : undefined}
                                value={draft.vpnInterfaceName}
                                onChange={(e) => updateField("vpnInterfaceName", e.target.value)}
                                placeholder="wg-vpn0"
                                autoCorrect="off"
                                autoCapitalize="none"
                                spellCheck={false}
                              />
                              {detectedInterfaces.length > 0 && (
                                <datalist id={adapterListId}>
                                  {detectedInterfaces.map((iface) => (
                                    <option key={iface.name} value={iface.name} />
                                  ))}
                                </datalist>
                              )}
                            </label>
                            {renderDnsSelect()}
                          </div>
                          {renderDohOrDotInput()}

                          <label className="wizard-switch-row">
                            <span className="wizard-switch-label">
                              <span>VPN Kill-Switch (stop transfers if VPN drops)</span>
                              <HelpTip
                                topic="VPN Kill-Switch"
                                summary="Automatically stops active connections and blocks new ones if your VPN adapter disappears."
                                whyItProtects="Prevents accidental leaks during VPN drops or restarts."
                              />
                            </span>
                            <input
                              type="checkbox"
                              className="toggle-switch"
                              checked={draft.strictKillSwitch}
                              onChange={(e) => updateField("strictKillSwitch", e.target.checked)}
                            />
                          </label>

                          <label className="wizard-switch-row">
                            <span className="wizard-switch-label">
                              <span>Block IPv6 when VPN only supports IPv4</span>
                            </span>
                            <input
                              type="checkbox"
                              className="toggle-switch"
                              checked={draft.suppressV6IfV4Only}
                              onChange={(e) => updateField("suppressV6IfV4Only", e.target.checked)}
                            />
                          </label>
                        </>
                      )}

                      {opt.mode === "socks5_proxy" && (
                        <>
                          <div className="wizard-fields-2col">
                            <label className="field-label">
                              <span>SOCKS5 Host</span>
                              <input
                                type="text"
                                className="wizard-mono-input"
                                value={draft.socks5Host}
                                onChange={(e) => updateField("socks5Host", e.target.value)}
                                autoCorrect="off"
                                autoCapitalize="none"
                                spellCheck={false}
                              />
                            </label>
                            <label className="field-label">
                              <span>SOCKS5 Port</span>
                              <input
                                type="number"
                                className="tabular-nums"
                                value={draft.socks5Port}
                                onChange={(e) =>
                                  updateField("socks5Port", Number(e.target.value) || 0)
                                }
                              />
                            </label>
                          </div>
                          {renderDnsSelect()}
                          {renderDohOrDotInput()}
                          <label className="wizard-switch-row">
                            <span className="wizard-switch-label">
                              <span>Resolve hostnames through proxy (prevents local DNS leaks)</span>
                            </span>
                            <input
                              type="checkbox"
                              className="toggle-switch"
                              checked={draft.socks5ProxyHostnames}
                              onChange={(e) =>
                                updateField("socks5ProxyHostnames", e.target.checked)
                              }
                            />
                          </label>
                        </>
                      )}

                      {opt.mode === "i2p_sam" && (
                        <>
                          <div className="wizard-fields-2col">
                            <label className="field-label">
                              <span>I2P Bridge Address</span>
                              <input
                                type="text"
                                className="wizard-mono-input"
                                value={draft.i2pSamEndpoint}
                                onChange={(e) => updateField("i2pSamEndpoint", e.target.value)}
                                autoCorrect="off"
                                autoCapitalize="none"
                                spellCheck={false}
                              />
                            </label>
                            {renderDnsSelect()}
                          </div>
                          {renderDohOrDotInput()}
                        </>
                      )}

                      {opt.mode === "clearnet" && (
                        <>
                          <div
                            role="alert"
                            data-testid="clearnet-risk-warning"
                            className="danger-banner"
                          >
                            <strong>Privacy Warning:</strong> Direct connection exposes your real
                            public IP address to peers and trackers and turns off VPN kill-switch
                            protection.
                          </div>
                          {renderDnsSelect()}
                          {renderDohOrDotInput()}
                        </>
                      )}
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        )}

        {step === 2 && (
          <div className="wizard-panel" data-testid="wizard-step-2">
            <label
              className="wizard-toggle-card wizard-stagger-card"
              style={{ "--stagger-index": 0 } as React.CSSProperties}
            >
              <span className="wizard-toggle-copy">
                <span className="wizard-toggle-title-row">
                  <span className="wizard-opt-title">Stealth Fingerprint Mode</span>
                  <span className="wizard-badge-rec">Recommended</span>
                  <HelpTip
                    topic="Stealth Mode"
                    summary="Hides app and version banners and randomizes identifiers sent to peers."
                    whyItProtects="Reduces passive tracking and client fingerprinting in public swarms."
                  />
                </span>
                <span className="wizard-opt-sub">
                  Hide app name and version from peers and randomize swarm identifiers
                </span>
              </span>
              <input
                type="checkbox"
                className="toggle-switch"
                checked={draft.stealthMode}
                onChange={(e) => updateField("stealthMode", e.target.checked)}
              />
            </label>

            <div
              className="wizard-section-card wizard-stagger-card"
              style={{ "--stagger-index": 1 } as React.CSSProperties}
            >
              <label className="field-label">
                <span className="field-label-head">
                  <span>Peer Traffic Obfuscation (MSE/PE)</span>
                  <HelpTip
                    topic="Peer Traffic Obfuscation (MSE/PE)"
                    summary="Obfuscates peer-to-peer streams with MSE/PE (not strong confidentiality; use a VPN for real encryption). Preferred obfuscates when supported; Required rejects plaintext peers."
                    whyItProtects="Helps resist passive ISP traffic-shaping and protocol fingerprinting."
                  />
                </span>
                <select
                  aria-label="Wizard Obfuscation Policy"
                  value={draft.encryptionPolicy}
                  onChange={(e) =>
                    updateField("encryptionPolicy", e.target.value as EncryptionPolicyMode)
                  }
                >
                  <option value="required">Required (Obfuscated Only)</option>
                  <option value="preferred">Preferred (Recommended for compatibility)</option>
                  <option value="disabled">Disabled</option>
                </select>
              </label>
            </div>

            <label
              className="wizard-toggle-card wizard-stagger-card"
              style={{ "--stagger-index": 2 } as React.CSSProperties}
            >
              <span className="wizard-toggle-copy">
                <span className="wizard-toggle-title-row">
                  <span className="wizard-opt-title">Private-Torrent Lockdown</span>
                  <HelpTip
                    topic="Private-Torrent Lockdown"
                    summary="Disables peer sharing on private torrents so peers come only from the private tracker."
                    whyItProtects="Keeps private tracker accounts safe and prevents metadata leaks."
                  />
                </span>
                <span className="wizard-opt-sub">
                  Disable DHT, peer exchange, and local discovery for private torrents
                </span>
              </span>
              <input
                type="checkbox"
                className="toggle-switch"
                checked={draft.bep27PrivateLockdown}
                onChange={(e) => updateField("bep27PrivateLockdown", e.target.checked)}
              />
            </label>
          </div>
        )}

        {step === 3 && (
          <div className="wizard-panel" data-testid="wizard-step-3">
            <div
              className="wizard-section-card wizard-stagger-card"
              style={{ "--stagger-index": 0 } as React.CSSProperties}
            >
              <div className="field-label">
                <label htmlFor={defaultSaveId}>Default Download Folder</label>
                <div className="inline-add-row">
                  {!capabilities.canUseCustomSavePath && canPickLocalFolder ? (
                    <select
                      id={defaultSaveId}
                      aria-describedby={defaultSaveHelpId}
                      value={draft.defaultSavePath}
                      onChange={(e) => updateField("defaultSavePath", e.target.value)}
                    >
                      {(() => {
                        const options: string[] = [];
                        for (const root of draft.approvedSaveRoots) {
                          if (root && !options.includes(root)) {
                            options.push(root);
                          }
                        }
                        if (draft.defaultSavePath && !options.includes(draft.defaultSavePath)) {
                          options.push(draft.defaultSavePath);
                        }
                        return options.map((root) => (
                          <option key={root} value={root}>
                            {root}
                          </option>
                        ));
                      })()}
                    </select>
                  ) : (
                    <input
                      id={defaultSaveId}
                      type="text"
                      className="wizard-mono-input"
                      aria-describedby={defaultSaveHelpId}
                      value={draft.defaultSavePath}
                      onChange={(e) => updateField("defaultSavePath", e.target.value)}
                      autoCorrect="off"
                      autoCapitalize="none"
                      spellCheck={false}
                    />
                  )}
                  {canPickLocalFolder && (
                    <button
                      type="button"
                      className="btn-compact"
                      data-testid="wizard-pick-folder-btn"
                      onClick={() => void handlePickDefaultFolder()}
                    >
                      Choose Folder...
                    </button>
                  )}
                </div>
                <span id={defaultSaveHelpId} className="wizard-opt-sub">
                  Pre-selected folder when adding new downloads. Must be an approved download folder.
                </span>
              </div>

              <div className="roots-editor">
                <span className="field-title">Approved Download Folders</span>
                <p className="wizard-opt-sub">
                  Folders Diskrete is allowed to write to on this PC (used by both this desktop app and any paired remote devices).
                </p>
                <ul className="wizard-roots-chips">
                  {draft.approvedSaveRoots.map((root) => (
                    <li key={root} className="wizard-root-pill">
                      <code dir="ltr">{root}</code>
                      {capabilities.canUseCustomSavePath && draft.approvedSaveRoots.length > 1 && (
                        <button
                          type="button"
                          className="wizard-chip-remove"
                          onClick={() => handleRemoveRoot(root)}
                          aria-label={`Remove approved download folder ${root}`}
                        >
                          ×
                        </button>
                      )}
                      {!capabilities.canUseCustomSavePath &&
                        canRemoveLocalFolder &&
                        draft.approvedSaveRoots.length > 1 && (
                          <button
                            type="button"
                            className="wizard-chip-remove"
                            onClick={() => void handleRemoveApprovedRootNative(root)}
                            aria-label={`Remove approved download folder ${root}`}
                          >
                            ×
                          </button>
                        )}
                    </li>
                  ))}
                </ul>
                {capabilities.canUseCustomSavePath ? (
                  <div className="inline-add-row">
                    <input
                      type="text"
                      className="wizard-mono-input"
                      aria-label="New Approved Download Folder"
                      placeholder="/media/anime"
                      value={newRoot}
                      onChange={(e) => setNewRoot(e.target.value)}
                      autoCorrect="off"
                      autoCapitalize="none"
                      spellCheck={false}
                    />
                    <button type="button" className="btn-compact" onClick={handleAddRoot}>
                      Add Folder
                    </button>
                  </div>
                ) : (
                  canPickLocalFolder && (
                    <div className="inline-add-row">
                      <button
                        type="button"
                        className="btn-compact"
                        data-testid="wizard-add-approved-folder-btn"
                        onClick={() => void handlePickApprovedRoot()}
                      >
                        Add Folder...
                      </button>
                    </div>
                  )
                )}
              </div>
            </div>

            <div
              className="wizard-section-card wizard-selftest-box wizard-stagger-card"
              style={{ "--stagger-index": 1 } as React.CSSProperties}
            >
              <div className="wizard-selftest-head">
                <div>
                  <div className="wizard-opt-title">Verify Privacy Setup Before Downloading</div>
                  <div className="wizard-opt-sub">{summarizeDraftRoute(draft)}</div>
                </div>
                <button
                  type="button"
                  className="btn-compact"
                  disabled={testingLeak}
                  onClick={() => void handleTriggerWizardLeakTest()}
                  data-testid="wizard-run-leak-test-btn"
                >
                  {testingLeak ? "Testing..." : "Run Leak Self-Test"}
                </button>
              </div>

              <div className="wizard-summary-grid">
                <div className="wizard-summary-tile">
                  <span className="wizard-summary-k">Kill-Switch</span>
                  <span
                    className={`wizard-summary-v ${
                      draft.compartmentMode === "clearnet" || !draft.strictKillSwitch
                        ? "is-warn"
                        : "is-ok"
                    }`}
                  >
                    {draft.compartmentMode === "vpn_interface"
                      ? draft.strictKillSwitch
                        ? "Fail-closed ON"
                        : "Disabled"
                      : draft.compartmentMode === "socks5_proxy"
                        ? "Proxy bounded"
                        : "Off (Exposed)"}
                  </span>
                </div>
                <div className="wizard-summary-tile">
                  <span className="wizard-summary-k">DNS Policy</span>
                  <span className="wizard-summary-v">{formatDnsLabel(draft.dnsPolicy)}</span>
                </div>
                <div className="wizard-summary-tile">
                  <span className="wizard-summary-k">Stealth Mode</span>
                  <span className="wizard-summary-v">
                    {draft.stealthMode ? "Active" : "Standard"}
                  </span>
                </div>
                <div className="wizard-summary-tile">
                  <span className="wizard-summary-k">Private Lockdown</span>
                  <span className="wizard-summary-v">
                    {draft.bep27PrivateLockdown ? "Enforced" : "Relaxed"}
                  </span>
                </div>
              </div>

              {leakReport && (
                <div className="wizard-leak-result" data-testid="wizard-leak-result">
                  <span
                    className={`badge ${
                      leakReport.overall === "pass"
                        ? "badge-pass"
                        : leakReport.overall === "warn"
                          ? "badge-warn"
                          : "badge-danger"
                    }`}
                  >
                    {leakReport.overall.toUpperCase()}
                  </span>
                  <span>
                    {leakReport.egressSummary} ·{" "}
                    {leakReport.steps.find((s) => s.id === "simulated-drop")?.detail ??
                      (leakReport.leakedClearnetBytes != null
                        ? `${leakReport.leakedClearnetBytes} leaked bytes`
                        : "Live drop test not run")}
                  </span>
                </div>
              )}
            </div>
          </div>
        )}

        {errorMsg && (
          <div role="alert" className="error-banner">
            {errorMsg}
          </div>
        )}
      </div>

      <div className="modal-footer wizard-b-footer">
        <div>
          {step > 1 ? (
            <button
              type="button"
              className="btn-compact"
              onClick={() => setStep((s) => (s === 3 ? 2 : 1))}
            >
              Back
            </button>
          ) : (
            <span className="wizard-foot-note">No background connections until you finish</span>
          )}
        </div>
        <div className="footer-right-actions">
          {step < 3 ? (
            <button
              type="button"
              className="btn-primary"
              onClick={() => setStep((s) => (s === 1 ? 2 : 3))}
            >
              Next
            </button>
          ) : (
            <button
              type="button"
              className="btn-primary"
              disabled={saving}
              onClick={() => void handleApplyAndFinish()}
            >
              {saving ? "Applying..." : "Finish & Apply Setup"}
            </button>
          )}
        </div>
      </div>
    </ModalDialog>
  );
};
