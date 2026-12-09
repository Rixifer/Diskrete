import type { SandboxDiagnosticsView } from "../types/api";
import type { ControlTransport } from "../transport/ControlTransport";
import type {
  AppSettings,
  LeakCheckStep,
  LeakSelfTestReport,
} from "../types/settings";

export interface LeakProbeOverride {
  simulatedDropLeakedBytes?: number;
  killSwitchEngagedOnDrop?: boolean;
  localDnsLeakDetected?: boolean;
  boundInterfaceActive?: boolean;
  egressAddress?: string;
}

/**
 * Runs a fail-closed leak self-test (route, DNS, and WebRTC/IP checks) against the active transport.
 * Prefers a native OS namespace/socket probe when supplied by the desktop IPC bridge.
 */
export async function runKillSwitchLeakSelfTest(
  settings: AppSettings,
  transport: ControlTransport,
  probeOverride?: LeakProbeOverride,
): Promise<LeakSelfTestReport> {
  // If the Tauri IPC bridge supplies a native OS netns/socket probe, prefer it when no override is passed.
  if (!probeOverride && transport.runLeakSelfTest) {
    return transport.runLeakSelfTest(settings);
  }

  let statusClientIp = "unavailable";
  let lanAuthority: string | undefined;
  let livePolicy = "unknown";
  let liveReady = false;
  let restartRequired = false;
  let sandboxTiers: SandboxDiagnosticsView | null = null;
  let externalIpWarning: string | undefined;
  let statusCheckError: string | null = null;

  try {
    const status = await transport.getStatus();
    statusClientIp = status.client_ip;
    lanAuthority = status.lan_https_authority;
    livePolicy = status.compartment_policy ?? "unknown";
    liveReady = status.compartment_ready ?? false;
    restartRequired = status.restart_required ?? false;
    sandboxTiers = status.sandbox_tiers ?? null;
    externalIpWarning = status.privacy_health?.external_ip_warning || undefined;
  } catch (err) {
    statusCheckError = err instanceof Error ? err.message : "Failed to query daemon status";
  }

  const effectiveReady =
    probeOverride?.boundInterfaceActive !== undefined
      ? probeOverride.boundInterfaceActive && livePolicy !== "clearnet" && !statusCheckError
      : liveReady && !statusCheckError;

  const steps: LeakCheckStep[] = [];

  const formatPolicyName = (p: string): string => {
    switch (p) {
      case "vpn_interface":
        return "VPN Adapter";
      case "socks5_proxy":
        return "SOCKS5 Proxy";
      case "i2p_sam":
        return "I2P Network";
      case "clearnet":
        return "Clearnet (Direct)";
      case "unconfigured":
        return "Unconfigured (Standby)";
      default:
        return p;
    }
  };
  const policyLabel = formatPolicyName(livePolicy);

  // 1. Authoritative live daemon egress compartment posture (ignores client draft posture).
  if (statusCheckError || livePolicy === "unknown") {
    steps.push({
      id: "bound-interface",
      title: "Network Route Isolation",
      status: "fail",
      detail: statusCheckError
        ? `Unable to check the background service: ${statusCheckError}`
        : "Background service did not report its active network route.",
      remediation: "Make sure the Diskrete background service is running.",
    });
  } else if (livePolicy === "unconfigured") {
    steps.push({
      id: "bound-interface",
      title: "Network Route Isolation",
      status: "fail",
      detail: "No network route is configured yet; Diskrete is in fail-closed standby with downloads blocked.",
      remediation:
        "Finish Privacy & Network Setup to choose a VPN Adapter, SOCKS5 Proxy, or Direct Connection.",
    });
  } else if (livePolicy === "clearnet") {
    steps.push({
      id: "bound-interface",
      title: "Network Route Isolation",
      status: "fail",
      detail: `Live daemon policy is Clearnet (client IP ${statusClientIp}) with no VPN or proxy protection.`,
      remediation:
        "Choose a VPN Adapter, SOCKS5 Proxy, or I2P route in Settings and restart the service.",
    });
  } else if (!effectiveReady) {
    steps.push({
      id: "bound-interface",
      title: "Network Route Isolation",
      status: "fail",
      detail: `${policyLabel} route is offline; the kill-switch is blocking traffic.`,
      remediation:
        "Make sure your VPN adapter or proxy bridge is connected.",
    });
  } else {
    steps.push({
      id: "bound-interface",
      title: "Network Route Isolation",
      status: "pass",
      detail: `${policyLabel} route is active and ready (client IP ${statusClientIp}).`,
    });
  }

  // 2. Zero ambient OS DNS leaks
  const localDnsLeak = probeOverride?.localDnsLeakDetected ?? false;
  if (localDnsLeak) {
    steps.push({
      id: "dns-leak",
      title: "DNS Leak Protection",
      status: "fail",
      detail: "A DNS lookup bypassed your protected route.",
      remediation:
        "Turn on Resolve Hostnames via Proxy or Encrypted DNS (DoH/DoT) in Privacy & Network.",
    });
  } else if (
    statusCheckError ||
    livePolicy === "unknown" ||
    livePolicy === "clearnet" ||
    livePolicy === "unconfigured" ||
    !effectiveReady
  ) {
    steps.push({
      id: "dns-leak",
      title: "DNS Leak Protection",
      status: "fail",
      detail:
        livePolicy === "clearnet"
          ? "Direct connection sends DNS lookups through your regular ISP."
          : livePolicy === "unconfigured"
            ? "No network route is configured yet; finish setup before downloading."
            : "Cannot verify DNS protection while your protected route is offline.",
      remediation: "Connect through an active VPN Adapter or SOCKS5 Proxy.",
    });
  } else {
    steps.push({
      id: "dns-leak",
      title: "DNS Leak Protection",
      status: "warn",
      detail: `Configured to keep DNS inside ${policyLabel} (zero ambient OS lookups), but an external DNS capture was not run.`,
      remediation:
        "Review your DNS setting in Privacy & Network (Encrypted DoH/DoT or Proxy Remote DNS) and optionally verify with an external DNS leak test once downloading.",
    });
  }

  // 3. Honest drop verification — NEVER fabricate a synthetic leaked-byte count!
  const injectedFailure =
    (probeOverride?.simulatedDropLeakedBytes !== undefined &&
      probeOverride.simulatedDropLeakedBytes > 0) ||
    probeOverride?.killSwitchEngagedOnDrop === false;
  const leakedBytes = probeOverride?.simulatedDropLeakedBytes ?? null;

  if (injectedFailure) {
    const measuredNote =
      leakedBytes !== null ? `${leakedBytes} clearnet bytes leaked` : "unmeasured clearnet leak";
    steps.push({
      id: "simulated-drop",
      title: "VPN Drop Protection",
      status: "fail",
      detail: `Tunnel drop check detected a leak: ${measuredNote} (kill-switch active: ${probeOverride?.killSwitchEngagedOnDrop ? "yes" : "no"}).`,
      remediation:
        "Connect through a VPN Adapter or SOCKS5 Proxy with Kill-Switch enabled, then re-run this test.",
    });
  } else if (
    statusCheckError ||
    livePolicy === "unknown" ||
    livePolicy === "clearnet" ||
    livePolicy === "unconfigured" ||
    !effectiveReady
  ) {
    steps.push({
      id: "simulated-drop",
      title: "VPN Drop Protection",
      status: "fail",
      detail:
        "Drop protection cannot be checked while your protected route is offline or set to Direct Connection.",
      remediation:
        "Connect through a VPN Adapter or SOCKS5 Proxy in Privacy & Network settings, then re-run this test.",
    });
  } else {
    steps.push({
      id: "simulated-drop",
      title: "VPN Drop Protection",
      status: "warn",
      detail: "Kill-switch is enabled, but a live VPN disconnect has not been tested automatically.",
      remediation:
        "To verify drop protection on any OS: start a legal test download, briefly disconnect your VPN, and confirm Diskrete pauses all traffic until the VPN reconnects.",
    });
  }

  // 4. Saved vs. live compartment sync & stealth posture
  if (restartRequired) {
    steps.push({
      id: "bep27-stealth",
      title: "Privacy & Obfuscation Defaults",
      status: "warn",
      detail: `Saved network changes are not active yet (still using ${policyLabel}); restart required.${lanAuthority ? ` Remote: ${lanAuthority}` : ""}`,
      remediation: "Restart Diskrete so your saved network route changes take effect.",
    });
  } else {
    const allStrict =
      settings.bep27PrivateLockdown && settings.stealthMode && settings.encryptionPolicy === "required";
    steps.push({
      id: "bep27-stealth",
      title: "Privacy & Obfuscation Defaults",
      status: allStrict ? "pass" : "warn",
      detail: `Route: ${policyLabel} · Private lockdown: ${settings.bep27PrivateLockdown ? "on" : "off"} · Stealth: ${settings.stealthMode ? "on" : "off"} · MSE Obfuscation: ${settings.encryptionPolicy}${lanAuthority ? ` · Remote: ${lanAuthority}` : ""}`,
      remediation: allStrict
        ? undefined
        : "Enable Private-Torrent Lockdown, Stealth Mode, and Required MSE peer obfuscation.",
    });
  }

  // 5. Passive external-IP warning if reported by daemon
  if (externalIpWarning) {
    steps.push({
      id: "passive-exit-ip",
      title: "Passive Exit-IP Consistency",
      status: "warn",
      detail: externalIpWarning,
      remediation:
        "Verify your VPN adapter is active and bound properly in Privacy & Network settings.",
    });
  }

  // 6. Optional process confinement status from live daemon
  if (sandboxTiers) {
    const isFullTier = (tier?: string): boolean => tier === "enforced" || tier === "full";
    const fullIsolation =
      isFullTier(sandboxTiers.engine?.tier) && isFullTier(sandboxTiers.parser_worker?.tier);
    const describeTier = (tier?: string): string => {
      switch (tier) {
        case "enforced":
          return "enforced OS sandbox";
        case "full":
          return "full OS sandbox";
        case "best_effort":
          return "best-effort OS sandbox";
        case "partial":
          return "partial OS sandbox";
        case "fallback":
          return "fallback restrictions only";
        case "degraded":
        case "none":
          return "degraded / unconfined";
        default:
          return "not reported";
      }
    };
    const wfpNote = sandboxTiers.wfp_helper
      ? `; Windows WFP helper: ${describeTier(sandboxTiers.wfp_helper.tier)}`
      : "";
    steps.push({
      id: "process-confinement",
      title: "Process & File Confinement",
      status: fullIsolation ? "pass" : "warn",
      detail: `Torrent engine: ${describeTier(sandboxTiers.engine?.tier)}; metadata parser: ${describeTier(sandboxTiers.parser_worker?.tier)}; launcher: ${describeTier(sandboxTiers.exec_launcher?.tier)}${wfpNote}.`,
      remediation: fullIsolation
        ? undefined
        : "Your OS environment limits one or more sandbox layers; Diskrete still runs the parser and external launcher in separate worker processes.",
    });
  }

  const overall: "pass" | "warn" | "fail" = steps.some((s) => s.status === "fail")
    ? "fail"
    : steps.some((s) => s.status === "warn")
      ? "warn"
      : "pass";
  const egressSummary =
    probeOverride?.egressAddress ?? `${policyLabel} (${effectiveReady ? "Ready" : "Offline"})`;

  return {
    timestampIso: new Date().toISOString(),
    overall,
    leakedClearnetBytes: leakedBytes,
    egressSummary,
    sandboxTiers,
    steps,
  };
}
