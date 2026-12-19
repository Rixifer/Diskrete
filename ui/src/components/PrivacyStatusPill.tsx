import React, { useCallback, useEffect, useId, useLayoutEffect, useRef, useState } from "react";
import { createPortal } from "react-dom";
import type { PrivacyHealthView, RbacScope } from "../types/api";
import type { AppSettings } from "../types/settings";
import type { TransportMode, WsConnectionState } from "../transport/ControlTransport";
import { formatDnsPolicyLabel, formatScopeLabel } from "../utils/format";
import { HelpTip } from "./HelpTip";

export interface PrivacyStatusPillProps {
  settings: AppSettings;
  wsState: WsConnectionState;
  transportMode: TransportMode;
  scope: RbacScope;
  privacyHealth?: PrivacyHealthView | null;
  /** The most recent live health read failed; `privacyHealth` is last-known, not current. */
  privacyHealthStale?: boolean;
  /** Render as full-width horizontal deck strip (`bar`) or stacked left-sidebar module (`sidebar`). */
  layout?: "bar" | "sidebar";
  onOpenWizard: () => void;
}

function formatConnectionLabel(wsState: WsConnectionState): string {
  switch (wsState) {
    case "connected":
      return "Live";
    case "connecting":
      return "Connecting";
    case "reconnecting":
      return "Reconnecting";
    case "disconnected":
    case "error":
      return "Offline";
    default:
      return "Connecting";
  }
}

interface PillTooltipPos {
  top: number;
  left: number;
  maxWidth: number;
  placement: "below" | "above" | "right";
}

interface SidebarKvHintRowProps {
  label: string;
  value: React.ReactNode;
  hintTitle: string;
  hintBody: string;
  actionCue?: string;
  onAction?: () => void;
  rowTestId: string;
  className?: string;
}

const SidebarKvHintRow: React.FC<SidebarKvHintRowProps> = ({
  label,
  value,
  hintTitle,
  hintBody,
  actionCue,
  onAction,
  rowTestId,
  className = "",
}) => {
  const [hovered, setHovered] = useState(false);
  const [focused, setFocused] = useState(false);
  const [pos, setPos] = useState<{ top: number; left: number; maxWidth: number } | null>(null);
  const rowRef = useRef<HTMLButtonElement | null>(null);
  const tipRef = useRef<HTMLDivElement | null>(null);
  const suppressNextFocusRef = useRef(false);
  const pointerDownRef = useRef(false);
  const tooltipId = useId();
  const isOpen = hovered || focused;

  const updatePos = useCallback(() => {
    const row = rowRef.current;
    if (!row || typeof window === "undefined") return;
    const rect = row.getBoundingClientRect();
    const vw = window.innerWidth || 1024;
    const vh = window.innerHeight || 768;
    const margin = 12;
    const maxWidth = Math.min(268, Math.max(200, vw - margin * 2));
    const measuredHeight = tipRef.current?.getBoundingClientRect().height || 100;
    const left =
      rect.right + 12 + maxWidth + margin <= vw
        ? rect.right + 12
        : Math.max(margin, vw - maxWidth - margin);
    const preferredTop = Math.round(rect.top + rect.height / 2 - measuredHeight / 2);
    const top = Math.max(margin, Math.min(Math.max(margin, vh - measuredHeight - margin), preferredTop));
    setPos((prev) =>
      prev && prev.top === top && prev.left === left && prev.maxWidth === maxWidth
        ? prev
        : { top, left, maxWidth }
    );
  }, []);

  useLayoutEffect(() => {
    if (!isOpen) return;
    const raf = window.requestAnimationFrame(() => updatePos());
    updatePos();
    const onResize = () => updatePos();
    window.addEventListener("scroll", onResize, true);
    window.addEventListener("resize", onResize);
    return () => {
      window.cancelAnimationFrame(raf);
      window.removeEventListener("scroll", onResize, true);
      window.removeEventListener("resize", onResize);
    };
  }, [isOpen, updatePos]);

  useEffect(() => {
    if (!isOpen) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        setHovered(false);
        setFocused(false);
      }
    };
    document.addEventListener("keydown", onKeyDown);
    return () => {
      document.removeEventListener("keydown", onKeyDown);
    };
  }, [isOpen]);

  const rowClassName = [
    "sb-kv-row",
    "is-hintable",
    onAction ? "is-actionable" : "",
    isOpen ? "is-open" : "",
    className,
  ]
    .filter(Boolean)
    .join(" ");

  const tipNode = isOpen ? (
    <div
      ref={tipRef}
      id={tooltipId}
      role="tooltip"
      className="help-tip-popover is-portaled sb-kv-tooltip"
      style={
        pos
          ? {
              position: "fixed",
              top: `${pos.top}px`,
              left: `${pos.left}px`,
              width: `${pos.maxWidth}px`,
              pointerEvents: "none",
              zIndex: 85,
            }
          : { pointerEvents: "none" }
      }
    >
      <div className="help-tip-title">{hintTitle}</div>
      <p className="help-tip-body">{hintBody}</p>
      {actionCue && <div className="help-tip-rec">{actionCue}</div>}
    </div>
  ) : null;

  return (
    <>
      <button
        ref={rowRef}
        type="button"
        className={rowClassName}
        data-testid={rowTestId}
        aria-describedby={isOpen ? tooltipId : undefined}
        onPointerDown={() => {
          pointerDownRef.current = true;
        }}
        onClick={() => {
          suppressNextFocusRef.current = true;
          pointerDownRef.current = false;
          setHovered(false);
          setFocused(false);
          rowRef.current?.blur();
          if (onAction) {
            onAction();
          }
        }}
        onMouseEnter={() => setHovered(true)}
        onMouseLeave={() => {
          setHovered(false);
          setFocused(false);
        }}
        onFocus={() => {
          if (suppressNextFocusRef.current) {
            suppressNextFocusRef.current = false;
            return;
          }
          if (pointerDownRef.current) {
            pointerDownRef.current = false;
            return;
          }
          setFocused(true);
        }}
        onBlur={() => {
          pointerDownRef.current = false;
          setFocused(false);
        }}
      >
        <span className="sb-kv-k">{label}</span>
        {value}
      </button>
      {tipNode && (typeof document !== "undefined" ? createPortal(tipNode, document.body) : tipNode)}
    </>
  );
};

export const PrivacyStatusPill: React.FC<PrivacyStatusPillProps> = ({
  settings,
  wsState,
  transportMode,
  scope,
  privacyHealth,
  privacyHealthStale = false,
  layout = "bar",
  onOpenWizard,
}) => {
  const [hovered, setHovered] = useState(false);
  const [focused, setFocused] = useState(false);
  const [tipPos, setTipPos] = useState<PillTooltipPos | null>(null);
  const pillBtnRef = useRef<HTMLButtonElement | null>(null);
  const tipRef = useRef<HTMLDivElement | null>(null);
  const suppressNextFocusRef = useRef(false);
  const pointerDownRef = useRef(false);
  const tooltipId = useId();
  const isTipOpen = hovered || focused;

  const rawLiveMode = privacyHealth?.compartment_mode;
  const isUnconfigured = rawLiveMode === "unconfigured";
  const effectiveMode: AppSettings["compartmentMode"] =
    rawLiveMode === "vpn_interface" ||
    rawLiveMode === "socks5_proxy" ||
    rawLiveMode === "i2p_sam" ||
    rawLiveMode === "clearnet"
      ? rawLiveMode
      : settings.compartmentMode;

  const isDirectOrDown =
    isUnconfigured ||
    effectiveMode === "clearnet" ||
    effectiveMode === "i2p_sam" ||
    (effectiveMode === "vpn_interface" && !settings.strictKillSwitch) ||
    privacyHealthStale ||
    (privacyHealth ? !privacyHealth.compartment_ready : false);
  const isPendingInitialHealth =
    privacyHealth == null &&
    !privacyHealthStale &&
    (wsState === "connecting" || wsState === "reconnecting");
  const hasIpv6Advisory = Boolean(privacyHealth?.ipv6_leak_risk) && !isDirectOrDown;
  const hasExtIpWarning = Boolean(privacyHealth?.external_ip_warning) && !isDirectOrDown;
  const hasAdvisory = hasIpv6Advisory || hasExtIpWarning;

  const effectiveVpnName =
    (effectiveMode === "vpn_interface" ? privacyHealth?.bound_interface : undefined) ||
    settings.vpnInterfaceName ||
    "Not set";

  let compartmentText = "";
  let shieldSubtext = "";
  let sidebarRouteLabel = "";
  let adapterDisplay = "";
  if (isPendingInitialHealth) {
    compartmentText = "Connecting...";
    shieldSubtext = "Detecting network settings";
    sidebarRouteLabel = "Connecting...";
    adapterDisplay = "Detecting network settings";
  } else if (isUnconfigured) {
    compartmentText = "Setup required";
    shieldSubtext = "No route configured";
    sidebarRouteLabel = "Setup required";
    adapterDisplay = "No route configured";
  } else {
    switch (effectiveMode) {
      case "vpn_interface":
        compartmentText = `VPN: ${effectiveVpnName}`;
        shieldSubtext = settings.strictKillSwitch ? "Kill-switch active" : "No kill-switch";
        sidebarRouteLabel = settings.strictKillSwitch ? "VPN · Kill-switch" : "VPN · No kill-switch";
        adapterDisplay = effectiveVpnName;
        break;
      case "socks5_proxy":
        compartmentText = `Proxy: ${settings.socks5Host}:${settings.socks5Port}`;
        shieldSubtext = settings.strictKillSwitch ? "Kill-switch active" : "SOCKS5 active";
        sidebarRouteLabel = settings.strictKillSwitch ? "Proxy · Kill-switch" : "SOCKS5 Proxy";
        adapterDisplay = `${settings.socks5Host}:${settings.socks5Port}`;
        break;
      case "i2p_sam":
        compartmentText = `I2P: ${settings.i2pSamEndpoint}`;
        shieldSubtext = "Unavailable (blocked)";
        sidebarRouteLabel = "I2P · Blocked (placeholder)";
        adapterDisplay = "Unavailable in 0.3.x";
        break;
      case "clearnet":
        compartmentText = "Direct (Exposed)";
        shieldSubtext = "Real IP visible";
        sidebarRouteLabel = "Direct · Exposed";
        adapterDisplay = "Real IP visible";
        break;
    }
  }

  if (isPendingInitialHealth) {
    shieldSubtext = "Detecting network settings";
    sidebarRouteLabel = "Connecting...";
  } else if (isUnconfigured) {
    shieldSubtext = "No route configured";
    sidebarRouteLabel = "Setup required";
  } else if (privacyHealthStale) {
    shieldSubtext = "Live status unavailable";
    sidebarRouteLabel = "Status unavailable";
  } else if (
    privacyHealth &&
    !privacyHealth.compartment_ready &&
    effectiveMode !== "clearnet" &&
    effectiveMode !== "i2p_sam"
  ) {
    shieldSubtext = "Protected route offline";
    sidebarRouteLabel = "Route offline";
  } else if (hasIpv6Advisory) {
    shieldSubtext = "Kill-switch active · IPv6 advisory";
  } else if (hasExtIpWarning) {
    shieldSubtext = "Kill-switch active · Exit-IP warning";
  }

  const updateTipPos = useCallback(() => {
    const btn = pillBtnRef.current;
    if (!btn || typeof window === "undefined") return;
    const rect = btn.getBoundingClientRect();
    const vw = window.innerWidth || 1024;
    const vh = window.innerHeight || 768;
    const margin = 12;
    const gap = 8;
    const maxWidth = Math.min(310, Math.max(220, vw - margin * 2));
    const measuredH = tipRef.current?.getBoundingClientRect().height || 132;
    if (layout === "sidebar" && rect.right + 10 + maxWidth + margin <= vw) {
      const left = rect.right + 10;
      const maxTop = Math.max(margin, vh - measuredH - margin);
      const top = Math.max(margin, Math.min(maxTop, rect.top));
      setTipPos({ top, left, maxWidth, placement: "right" });
      return;
    }
    const left = Math.max(margin, Math.min(vw - maxWidth - margin, rect.left));
    const spaceBelow = vh - rect.bottom - margin;
    const spaceAbove = rect.top - margin;
    const placement: "below" | "above" =
      spaceBelow < Math.min(190, measuredH + gap) && spaceAbove > spaceBelow ? "above" : "below";
    const rawTop = placement === "below" ? rect.bottom + gap : rect.top - gap;
    const minTop = placement === "below" ? margin : margin + measuredH;
    const maxTop =
      placement === "below"
        ? Math.max(margin, vh - measuredH - margin)
        : Math.max(margin + measuredH, vh - margin);
    const top = Math.max(minTop, Math.min(maxTop, rawTop));
    setTipPos({ top, left, maxWidth, placement });
  }, [layout]);

  useLayoutEffect(() => {
    if (!isTipOpen) return;
    updateTipPos();
    const onResize = () => updateTipPos();
    window.addEventListener("scroll", onResize, true);
    window.addEventListener("resize", onResize);
    return () => {
      window.removeEventListener("scroll", onResize, true);
      window.removeEventListener("resize", onResize);
    };
  }, [isTipOpen, updateTipPos]);

  useEffect(() => {
    if (!isTipOpen) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        setHovered(false);
        setFocused(false);
      }
    };
    document.addEventListener("keydown", onKeyDown);
    return () => document.removeEventListener("keydown", onKeyDown);
  }, [isTipOpen]);

  const pillStateClass = isPendingInitialHealth
    ? "is-pending"
    : isDirectOrDown
      ? "is-exposed is-danger"
      : hasAdvisory
        ? "is-exposed is-advisory"
        : "is-protected";

  const tooltipBody = isPendingInitialHealth
    ? "Waiting for the local Diskrete engine to finish starting and detect your active network route."
    : isUnconfigured
      ? "No network route is configured yet; Diskrete is in fail-closed standby until you complete Privacy & Network Setup."
      : isDirectOrDown
        ? "Your downloads are currently exposed or your protected route is offline."
        : hasIpv6Advisory && hasExtIpWarning
          ? `Diskrete itself stays locked inside ${compartmentText} (kill-switch active), but another adapter on this device has IPv6 enabled and passive observations reported an exit-IP warning.`
          : hasIpv6Advisory
            ? `Diskrete itself stays locked inside ${compartmentText} (kill-switch active), but another adapter on this device has IPv6 enabled.`
            : hasExtIpWarning
              ? `Diskrete stays locked inside ${compartmentText} (kill-switch active), but passive observations reported an exit-IP warning.`
              : `Diskrete traffic is locked to ${compartmentText} with leak protection active.`;

  const tooltipNode = isTipOpen ? (
    <div
      ref={tipRef}
      id={tooltipId}
      role="tooltip"
      data-testid="privacy-pill-tooltip"
      className="help-tip-popover is-portaled privacy-pill-tooltip"
      style={
        tipPos
          ? {
              position: "fixed",
              top: `${tipPos.top}px`,
              left: `${tipPos.left}px`,
              width: `${tipPos.maxWidth}px`,
              transform: tipPos.placement === "above" ? "translateY(-100%)" : undefined,
              pointerEvents: "none",
              zIndex: 85,
            }
          : { pointerEvents: "none" }
      }
    >
      <div className="help-tip-title">Network Route &amp; Privacy Setup</div>
      <p className="help-tip-body">{tooltipBody}</p>
      <div className="help-tip-rec">
        Click to open Privacy &amp; Network Setup. Clicking this indicator does not turn off your
        kill-switch.
      </div>
    </div>
  ) : null;

  const watchdogHelpTip = privacyHealth ? (
    <HelpTip
      topic="Live Privacy Watchdog"
      summary="Real-time status checks for your active download route:"
      align={layout === "sidebar" ? "side" : "right"}
      items={[
        {
          label: `DNS: ${formatDnsPolicyLabel(privacyHealth.dns_policy)}`,
          detail:
            "Tracker lookups stay inside your protected route instead of using your ISP's DNS.",
        },
        ...(privacyHealth.total_peers > 0
          ? [
              {
                label: `Obfuscated ${privacyHealth.encrypted_peers}/${privacyHealth.total_peers}`,
                detail:
                  "Connected peers using MSE/PE stream obfuscation to resist passive traffic-shaping (use a VPN for confidentiality).",
              },
            ]
          : []),
        ...(privacyHealth.blocked_internal_peers > 0
          ? [
              {
                label: `Blocked Local Peers (${privacyHealth.blocked_internal_peers})`,
                detail:
                  "Peers on private or local-network IPs automatically blocked to prevent LAN leaks.",
              },
            ]
          : []),
        ...(privacyHealth.mapped_external_port
          ? [
              {
                label: `Port ${privacyHealth.mapped_external_port}`,
                detail:
                  "Incoming port forwarded inside your VPN tunnel so more peers can connect.",
              },
            ]
          : []),
        ...(privacyHealth.ipv6_leak_risk
          ? [
              {
                label: "IPv6 Leak Risk",
                detail:
                  "Diskrete itself remains locked inside your VPN. Another network adapter on this device has IPv6 enabled, so other apps may send IPv6 traffic outside an IPv4-only VPN. Use a dual-stack VPN or turn off OS IPv6 if other apps must stay inside the tunnel.",
              },
            ]
          : []),
        ...(privacyHealth.external_ip_warning
          ? [
              {
                label: "Exit-IP Warning",
                detail: privacyHealth.external_ip_warning,
              },
            ]
          : []),
      ]}
      testId="help-tip-watchdog-summary"
    />
  ) : null;

  const shieldIconSvg = (size: number) => (
    <svg viewBox="0 0 24 24" width={size} height={size} fill="none">
      <path
        d="M12 3.5l7 3v5.2c0 4.3-2.9 7.9-7 9.1-4.1-1.2-7-4.8-7-9.1V6.5l7-3z"
        stroke="currentColor"
        strokeWidth="1.85"
        strokeLinejoin="round"
      />
      {isPendingInitialHealth ? (
        <path
          d="M9.5 12h.01M12 12h.01M14.5 12h.01"
          stroke="currentColor"
          strokeWidth="2.1"
          strokeLinecap="round"
        />
      ) : isDirectOrDown || hasAdvisory ? (
        <path
          d="M12 8.8v3.6m0 2.6h.01"
          stroke="currentColor"
          strokeWidth="1.9"
          strokeLinecap="round"
        />
      ) : (
        <path
          d="M9.4 12.1l1.8 1.8 3.5-3.7"
          stroke="currentColor"
          strokeWidth="1.85"
          strokeLinecap="round"
          strokeLinejoin="round"
        />
      )}
    </svg>
  );

  if (layout === "sidebar") {
    const connectionLabel = formatConnectionLabel(wsState);
    const sessionHintBody =
      transportMode === "ipc"
        ? scope === "DesktopUi"
          ? `Local desktop session on this PC (Desktop UI permissions). Live torrent updates are ${connectionLabel.toLowerCase()}.`
          : scope === "Admin"
            ? `Local desktop session on this PC (Admin permissions). Live torrent updates are ${connectionLabel.toLowerCase()}.`
            : `Local desktop session on this PC (${formatScopeLabel(scope)}). Live torrent updates are ${connectionLabel.toLowerCase()}.`
        : `Remote session over HTTPS${scope !== "Admin" ? ` (${formatScopeLabel(scope)})` : ""}. Live torrent updates are ${connectionLabel.toLowerCase()}.`;

    return (
      <div className="privacy-shield-bar is-sidebar" data-testid="privacy-status-pill">
        <div className="sb-section-head">
          <h2 className="sb-eyebrow">Network &amp; Privacy</h2>
        </div>

        <button
          ref={pillBtnRef}
          type="button"
          onPointerDown={() => {
            pointerDownRef.current = true;
          }}
          onClick={() => {
            suppressNextFocusRef.current = true;
            pointerDownRef.current = false;
            setHovered(false);
            setFocused(false);
            pillBtnRef.current?.blur();
            onOpenWizard();
          }}
          onMouseEnter={() => setHovered(true)}
          onMouseLeave={() => {
            setHovered(false);
            setFocused(false);
          }}
          onFocus={() => {
            if (suppressNextFocusRef.current) {
              suppressNextFocusRef.current = false;
              return;
            }
            if (pointerDownRef.current) {
              pointerDownRef.current = false;
              return;
            }
            setFocused(true);
          }}
          onBlur={() => {
            pointerDownRef.current = false;
            setFocused(false);
          }}
          className={`privacy-pill is-sidebar-card ${pillStateClass}`}
          data-testid="privacy-pill-btn"
          aria-label="Network route status: open Privacy & Network Setup"
          aria-describedby={isTipOpen ? tooltipId : undefined}
        >
          <span className="sb-route-line1">
            <span className="sb-route-line1-left">
              <span className="privacy-pill-icon is-compact" aria-hidden="true">
                {shieldIconSvg(13)}
              </span>
              <span className="sb-route-mode-text">{sidebarRouteLabel}</span>
            </span>
            <svg
              className="privacy-pill-chevron"
              viewBox="0 0 24 24"
              width="12"
              height="12"
              fill="none"
              aria-hidden="true"
            >
              <path
                d="M9 6l6 6-6 6"
                stroke="currentColor"
                strokeWidth="2"
                strokeLinecap="round"
                strokeLinejoin="round"
              />
            </svg>
          </span>
          <span className="sb-route-adapter" title={adapterDisplay}>
            {adapterDisplay}
          </span>
        </button>

        {tooltipNode &&
          (typeof document !== "undefined" ? createPortal(tooltipNode, document.body) : tooltipNode)}

        {privacyHealth && (privacyHealth.ipv6_leak_risk || !privacyHealth.compartment_ready || privacyHealth.external_ip_warning) && (
          <button
            type="button"
            className="sb-shield-alert"
            onClick={onOpenWizard}
            data-testid="sb-shield-alert"
          >
            <span className="sb-shield-alert-text">
              {!privacyHealth.compartment_ready
                ? "Route offline · Paused"
                : privacyHealth.external_ip_warning
                  ? "Exit IP mismatch · Check"
                  : "IPv6 Leak Risk · Fix"}
            </span>
            <span aria-hidden="true">›</span>
          </button>
        )}

        <details className="sb-network-details" data-testid="sb-network-details">
          <summary className="sb-network-details-summary">
            <span>Network details</span>
            <span className="sb-details-chevron" aria-hidden="true">
              ▾
            </span>
          </summary>
          <div className="sb-kv">
            <div className="sb-kv-grid">
              <SidebarKvHintRow
                rowTestId="watchdog-row-session"
                label="Session"
                hintTitle="Session & Connection"
                hintBody={sessionHintBody}
                value={
                  <span className="sb-kv-v transport-status-line">
                    <span className="status-chip" data-testid="transport-mode-badge">
                      {transportMode === "ipc" ? "Local" : "Remote"}
                    </span>
                    {scope !== "Admin" && (
                      <>
                        <span className="status-divider" aria-hidden="true" />
                        <span className="status-chip status-chip-scope" data-testid="active-scope-badge">
                          {formatScopeLabel(scope)}
                        </span>
                      </>
                    )}
                    <span className="status-divider" aria-hidden="true" />
                    <span className={`status-chip ws-${wsState}`} data-testid="ws-state-badge">
                      <span>{connectionLabel}</span>
                    </span>
                  </span>
                }
              />

              {privacyHealth && (
                <div className="privacy-watchdog-row is-sidebar-kv" data-testid="privacy-watchdog-row">
                  {privacyHealthStale && (
                    <SidebarKvHintRow
                      rowTestId="watchdog-row-stale"
                      label="Health"
                      hintTitle="Live Status Unavailable"
                      hintBody="Diskrete could not refresh live route health on the last check. Values shown are from the previous reading."
                      value={
                        <span className="watchdog-chip watchdog-chip-warn" data-testid="watchdog-stale-warn">
                          Status unavailable
                        </span>
                      }
                    />
                  )}
                  {!privacyHealth.compartment_ready && (
                    <SidebarKvHintRow
                      rowTestId="watchdog-row-tunnel"
                      label="Tunnel"
                      hintTitle="Protected Route Offline"
                      hintBody="Your configured VPN or proxy route is offline. With kill-switch active, torrent traffic stays paused until it recovers."
                      actionCue="Click to open Privacy & Network Setup."
                      onAction={onOpenWizard}
                      value={
                        <span className="watchdog-chip watchdog-chip-warn" data-testid="watchdog-tunnel-down">
                          Route offline
                        </span>
                      }
                    />
                  )}
                  <SidebarKvHintRow
                    rowTestId="watchdog-row-dns"
                    label="DNS"
                    hintTitle={`DNS: ${formatDnsPolicyLabel(privacyHealth.dns_policy)}`}
                    hintBody="Tracker lookups stay inside your protected route instead of using your ISP's DNS."
                    value={
                      <span className="sb-kv-v watchdog-chip" data-testid="watchdog-dns-chip">
                        {formatDnsPolicyLabel(privacyHealth.dns_policy)}
                      </span>
                    }
                  />
                  {privacyHealth.total_peers > 0 && (
                    <SidebarKvHintRow
                      rowTestId="watchdog-row-enc"
                      label="Obfuscated"
                      hintTitle={`Obfuscated ${privacyHealth.encrypted_peers}/${privacyHealth.total_peers}`}
                      hintBody="Connected peers using MSE/PE stream obfuscation to resist passive traffic-shaping (use a VPN for confidentiality)."
                      value={
                        <span className="sb-kv-v watchdog-chip" data-testid="watchdog-enc-chip">
                          {privacyHealth.encrypted_peers}/{privacyHealth.total_peers}
                        </span>
                      }
                    />
                  )}
                  {privacyHealth.blocked_internal_peers > 0 && (
                    <SidebarKvHintRow
                      rowTestId="watchdog-row-blocked"
                      label="Blocked"
                      hintTitle={`Blocked Local Peers (${privacyHealth.blocked_internal_peers})`}
                      hintBody="Peers on private or local-network IPs automatically blocked to prevent LAN leaks."
                      value={
                        <span className="sb-kv-v watchdog-chip" data-testid="watchdog-blocked-chip">
                          {privacyHealth.blocked_internal_peers} local
                        </span>
                      }
                    />
                  )}
                  {privacyHealth.mapped_external_port && (
                    <SidebarKvHintRow
                      rowTestId="watchdog-row-port"
                      label="Port"
                      hintTitle={`Port ${privacyHealth.mapped_external_port}`}
                      hintBody="Incoming port forwarded inside your VPN tunnel so more peers can connect."
                      value={
                        <span className="sb-kv-v watchdog-chip watchdog-chip-port" data-testid="watchdog-port-chip">
                          {privacyHealth.mapped_external_port}
                        </span>
                      }
                    />
                  )}
                  {privacyHealth.ipv6_leak_risk && (
                    <SidebarKvHintRow
                      rowTestId="watchdog-row-ipv6"
                      label="IPv6"
                      hintTitle="IPv6 Leak Risk"
                      hintBody="Diskrete itself remains locked inside your VPN. Another network adapter on this device has IPv6 enabled, so other apps may send IPv6 traffic outside an IPv4-only VPN. Use a dual-stack VPN or turn off OS IPv6 if other apps must stay inside the tunnel."
                      actionCue="Click to open Privacy & Network Setup."
                      onAction={onOpenWizard}
                      value={
                        <span className="watchdog-chip watchdog-chip-warn" data-testid="watchdog-ipv6-warn">
                          Leak Risk
                        </span>
                      }
                    />
                  )}
                  {privacyHealth.ipv6_leak_risk_unknown && (
                    <SidebarKvHintRow
                      rowTestId="watchdog-row-ipv6-unknown"
                      label="IPv6"
                      hintTitle="IPv6 Check Unavailable"
                      hintBody="Diskrete could not inspect other network adapters on this device for IPv6 leak risk."
                      value={
                        <span className="watchdog-chip" data-testid="watchdog-ipv6-unknown">
                          IPv6 check unavailable
                        </span>
                      }
                    />
                  )}
                  {privacyHealth.external_ip_warning && (
                    <SidebarKvHintRow
                      rowTestId="watchdog-row-ext-ip"
                      label="Exit IP"
                      hintTitle="Passive Exit-IP Warning"
                      hintBody={privacyHealth.external_ip_warning}
                      actionCue="Click to open Privacy & Network Setup."
                      onAction={onOpenWizard}
                      value={
                        <span className="watchdog-chip watchdog-chip-warn" data-testid="watchdog-ext-ip-warn">
                          Mismatch
                        </span>
                      }
                    />
                  )}
                </div>
              )}
            </div>
          </div>
        </details>
      </div>
    );
  }

  return (
    <div className="privacy-shield-bar" data-testid="privacy-status-pill">
      <button
        ref={pillBtnRef}
        type="button"
        onPointerDown={() => {
          pointerDownRef.current = true;
        }}
        onClick={() => {
          suppressNextFocusRef.current = true;
          pointerDownRef.current = false;
          setHovered(false);
          setFocused(false);
          pillBtnRef.current?.blur();
          onOpenWizard();
        }}
        onMouseEnter={() => setHovered(true)}
        onMouseLeave={() => {
          setHovered(false);
          setFocused(false);
        }}
        onFocus={() => {
          if (suppressNextFocusRef.current) {
            suppressNextFocusRef.current = false;
            return;
          }
          if (pointerDownRef.current) {
            pointerDownRef.current = false;
            return;
          }
          setFocused(true);
        }}
        onBlur={() => {
          pointerDownRef.current = false;
          setFocused(false);
        }}
        className={`privacy-pill ${pillStateClass}`}
        data-testid="privacy-pill-btn"
        aria-label="Network route status: open Privacy & Network Setup"
        aria-describedby={isTipOpen ? tooltipId : undefined}
      >
        <span className="privacy-pill-icon" aria-hidden="true">
          {shieldIconSvg(16)}
        </span>
        <span className="privacy-pill-text">
          <span className="privacy-pill-primary">{compartmentText}</span>
          <span className="pill-sub">{shieldSubtext}</span>
        </span>
        <svg
          className="privacy-pill-chevron"
          viewBox="0 0 24 24"
          width="14"
          height="14"
          fill="none"
          aria-hidden="true"
        >
          <path
            d="M9 6l6 6-6 6"
            stroke="currentColor"
            strokeWidth="2"
            strokeLinecap="round"
            strokeLinejoin="round"
          />
        </svg>
      </button>

      {tooltipNode &&
        (typeof document !== "undefined" ? createPortal(tooltipNode, document.body) : tooltipNode)}

      <div className="transport-status-line">
        <span className="status-chip" data-testid="transport-mode-badge">
          {transportMode === "ipc" ? "Local" : "Remote"}
        </span>
        {scope !== "Admin" && (
          <>
            <span className="status-divider" aria-hidden="true" />
            <span className="status-chip status-chip-scope" data-testid="active-scope-badge">
              {formatScopeLabel(scope)}
            </span>
          </>
        )}
        <span className="status-divider" aria-hidden="true" />
        <span className={`status-chip ws-${wsState}`} data-testid="ws-state-badge">
          <span>{formatConnectionLabel(wsState)}</span>
        </span>
      </div>

      {privacyHealth && (
        <div className="privacy-watchdog-row" data-testid="privacy-watchdog-row">
          {privacyHealthStale && (
            <span className="watchdog-chip watchdog-chip-warn" data-testid="watchdog-stale-warn">
              Status unavailable
            </span>
          )}
          {!privacyHealth.compartment_ready && (
            <span className="watchdog-chip watchdog-chip-warn" data-testid="watchdog-tunnel-down">
              Protected route offline
            </span>
          )}
          <span className="watchdog-chip" data-testid="watchdog-dns-chip">
            DNS: {formatDnsPolicyLabel(privacyHealth.dns_policy)}
          </span>
          {privacyHealth.total_peers > 0 && (
            <span className="watchdog-chip" data-testid="watchdog-enc-chip">
              Obfuscated {privacyHealth.encrypted_peers}/{privacyHealth.total_peers}
            </span>
          )}
          {privacyHealth.blocked_internal_peers > 0 && (
            <span className="watchdog-chip" data-testid="watchdog-blocked-chip">
              {privacyHealth.blocked_internal_peers} local blocked
            </span>
          )}
          {privacyHealth.mapped_external_port && (
            <span className="watchdog-chip watchdog-chip-port" data-testid="watchdog-port-chip">
              Port {privacyHealth.mapped_external_port}
            </span>
          )}
          {privacyHealth.ipv6_leak_risk && (
            <span className="watchdog-chip watchdog-chip-warn" data-testid="watchdog-ipv6-warn">
              IPv6 Leak Risk
            </span>
          )}
          {privacyHealth.ipv6_leak_risk_unknown && (
            <span className="watchdog-chip" data-testid="watchdog-ipv6-unknown">
              IPv6 check unavailable
            </span>
          )}
          {privacyHealth.external_ip_warning && (
            <span className="watchdog-chip watchdog-chip-warn" data-testid="watchdog-ext-ip-warn">
              Exit-IP Mismatch
            </span>
          )}
          {watchdogHelpTip}
        </div>
      )}
    </div>
  );
};
