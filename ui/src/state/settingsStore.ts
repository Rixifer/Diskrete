import type { ControlTransport } from "../transport/ControlTransport";
import {
  DEFAULT_APP_SETTINGS,
  type AppSettings,
  type SettingsTabId,
} from "../types/settings";

export interface SettingHelpInfo {
  summary: string;
  whyItProtects?: string;
  recommended?: string;
}

export interface SettingDescriptor {
  key: keyof AppSettings;
  label: string;
  description: string;
  tab: Exclude<SettingsTabId, "all">;
  adminOnly: boolean;
  kind: "select" | "text" | "number" | "boolean" | "string_list";
  options?: Array<{ value: string; label: string }>;
  advanced?: boolean;
  recommended?: boolean;
  help?: SettingHelpInfo;
}

export const SETTING_CATALOG: SettingDescriptor[] = [
  {
    key: "compartmentMode",
    label: "Network Route",
    description: "Send all torrent traffic through one chosen connection path.",
    tab: "privacy",
    adminOnly: true,
    kind: "select",
    help: {
      summary: "Pins every peer and tracker connection to one chosen network path.",
      whyItProtects: "Stops downloads from falling back to your normal internet if your VPN drops.",
      recommended: "VPN Adapter with VPN Kill-Switch enabled.",
    },
    options: [
      { value: "vpn_interface", label: "VPN Adapter (Recommended)" },
      { value: "socks5_proxy", label: "SOCKS5 Proxy" },
      { value: "i2p_sam", label: "I2P Anonymous Network (Placeholder: Fails Closed)" },
      { value: "clearnet", label: "Direct Connection (No VPN)" },
    ],
  },
  {
    key: "vpnInterfaceName",
    label: "VPN Interface Name",
    description: "Virtual tunnel adapter name (for example wg0 or tun0).",
    tab: "privacy",
    adminOnly: true,
    kind: "text",
    help: {
      summary: "Exact virtual network adapter created by your VPN app.",
      whyItProtects: "Traffic stops immediately if this adapter disappears.",
      recommended: "Use the detected adapter button above when available.",
    },
  },
  {
    key: "strictKillSwitch",
    label: "VPN Kill-Switch",
    description: "Stop all transfers immediately if your VPN disconnects.",
    tab: "privacy",
    adminOnly: true,
    kind: "boolean",
    recommended: true,
    help: {
      summary: "Closes active connections and blocks reconnects whenever your VPN adapter is offline.",
      whyItProtects: "Your real IP is never exposed during brief VPN drops or app restarts.",
      recommended: "Keep enabled unless testing Direct Connection.",
    },
  },
  {
    key: "suppressV6IfV4Only",
    label: "Block IPv6 on IPv4-Only VPN",
    description: "Drop IPv6 peers and lookups when your VPN only supports IPv4.",
    tab: "privacy",
    adminOnly: true,
    kind: "boolean",
    advanced: true,
    help: {
      summary: "Stops IPv6 connections when your VPN tunnel only routes IPv4 traffic.",
      whyItProtects: "Prevents your system from sending IPv6 traffic over Wi-Fi or Ethernet.",
      recommended: "Enabled.",
    },
  },
  {
    key: "addressFamily",
    label: "IP Version",
    description: "Allow IPv4, IPv6, or match the active adapter automatically.",
    tab: "privacy",
    adminOnly: true,
    kind: "select",
    advanced: true,
    help: {
      summary: "Limits which IP address versions connections can use.",
      whyItProtects: "Prevents unrouted IP families from bypassing your VPN.",
      recommended: "Auto From Adapter.",
    },
    options: [
      { value: "auto", label: "Auto From Adapter" },
      { value: "ipv4_only", label: "IPv4 Only" },
      { value: "ipv6_only", label: "IPv6 Only" },
    ],
  },
  {
    key: "dnsPolicy",
    label: "DNS Protection",
    description: "Resolve tracker addresses inside your tunnel instead of your ISP DNS.",
    tab: "privacy",
    adminOnly: true,
    kind: "select",
    help: {
      summary: "Chooses how tracker domain names are looked up inside your active route.",
      whyItProtects: "Keeps tracker lookups off your ISP's default DNS servers.",
      recommended: "Tunnel DNS Only when using a VPN.",
    },
    options: [
      { value: "interface_dns_only", label: "Tunnel DNS Only (Recommended)" },
      { value: "bound_doh", label: "Encrypted DNS over HTTPS (DoH)" },
      { value: "bound_dot", label: "Encrypted DNS over TLS (DoT)" },
      { value: "proxy_remote_only", label: "Proxy Remote DNS Only" },
    ],
  },
  {
    key: "dohOrDotEndpoints",
    label: "Encrypted DNS Servers",
    description: "DNS-over-HTTPS or DNS-over-TLS servers queried inside your tunnel.",
    tab: "privacy",
    adminOnly: true,
    kind: "text",
    help: {
      summary: "Comma-separated encrypted DNS servers used inside your active route.",
      recommended: "Only needed when using Encrypted DNS (DoH or DoT).",
    },
  },
  {
    key: "socks5Host",
    label: "SOCKS5 Proxy Host",
    description: "Hostname or IP address of your SOCKS5 proxy.",
    tab: "privacy",
    adminOnly: true,
    kind: "text",
    help: {
      summary: "Proxy server handling outbound peer and tracker connections.",
    },
  },
  {
    key: "socks5Port",
    label: "SOCKS5 Proxy Port",
    description: "TCP port of your SOCKS5 proxy (typically 1080).",
    tab: "privacy",
    adminOnly: true,
    kind: "number",
    help: {
      summary: "Port used for SOCKS5 connections.",
    },
  },
  {
    key: "socks5Username",
    label: "SOCKS5 Username",
    description: "Optional proxy username (passwords stay encrypted locally).",
    tab: "privacy",
    adminOnly: true,
    kind: "text",
    advanced: true,
    help: {
      summary: "Username sent during SOCKS5 sign-in.",
      whyItProtects: "Credentials stay encrypted on disk and hidden from logs.",
    },
  },
  {
    key: "socks5ProxyHostnames",
    label: "Resolve Hostnames via Proxy",
    description: "Let the proxy resolve tracker domains instead of local DNS.",
    tab: "privacy",
    adminOnly: true,
    kind: "boolean",
    advanced: true,
    help: {
      summary: "Sends domain names directly to the proxy instead of resolving them locally.",
      whyItProtects: "Prevents local DNS leaks when using a SOCKS5 proxy.",
      recommended: "Enabled.",
    },
  },
  {
    key: "socks5UdpAssociate",
    label: "Relay UDP via Proxy",
    description: "Send uTP and UDP tracker traffic through the SOCKS5 proxy.",
    tab: "privacy",
    adminOnly: true,
    kind: "boolean",
    advanced: true,
    help: {
      summary: "Forwards UDP traffic through the proxy instead of blocking UDP.",
      whyItProtects: "Turn off for TCP-only proxies so UDP traffic never leaks.",
    },
  },
  {
    key: "socks5BindInterface",
    label: "Proxy Network Adapter",
    description: "Optional network adapter name for outbound proxy connections.",
    tab: "privacy",
    adminOnly: true,
    kind: "text",
    advanced: true,
    help: {
      summary: "Pins proxy connections to one local network adapter.",
    },
  },
  {
    key: "i2pSamEndpoint",
    label: "I2P Bridge Address",
    description: "Local I2P SAM bridge address (default 127.0.0.1:7656). Currently a fail-closed placeholder in v0.3.x.",
    tab: "privacy",
    adminOnly: true,
    kind: "text",
    help: {
      summary: "Placeholder in v0.3.x: selecting I2P blocks all connections rather than falling back to clearnet until full SAMv3 support lands.",
    },
  },
  {
    key: "stealthMode",
    label: "Stealth Fingerprint Mode",
    description: "Randomize peer IDs and hide client app version details.",
    tab: "privacy",
    adminOnly: true,
    kind: "boolean",
    advanced: true,
    help: {
      summary: "Strips app name and version strings from peer handshakes and DHT queries.",
      recommended: "Enabled.",
    },
  },
  {
    key: "encryptionPolicy",
    label: "Peer Traffic Obfuscation (MSE/PE)",
    description: "Obfuscate peer streams against passive traffic-shaping (not cryptographic confidentiality; use a VPN for real encryption).",
    tab: "privacy",
    adminOnly: true,
    kind: "select",
    advanced: true,
    help: {
      summary: "Preferred obfuscates when peers support MSE/PE without silently downgrading MSE-capable peers; Required rejects plaintext peers.",
      recommended: "Required on clearnet; Preferred or Disabled inside a VPN tunnel.",
    },
    options: [
      { value: "required", label: "Required (Obfuscated Only)" },
      { value: "preferred", label: "Preferred (Recommended)" },
      { value: "disabled", label: "Disabled" },
    ],
  },
  {
    key: "bep27PrivateLockdown",
    label: "Private-Torrent Lockdown",
    description: "Disable DHT, peer exchange, and local discovery on private torrents.",
    tab: "privacy",
    adminOnly: true,
    kind: "boolean",
    advanced: true,
    help: {
      summary: "Ensures private torrents only contact their listed tracker.",
      whyItProtects: "Prevents private torrent hashes and passkeys from leaking to public DHT.",
      recommended: "Enabled.",
    },
  },
  {
    key: "vpnNatPmpEnabled",
    label: "VPN Port Forwarding (NAT-PMP)",
    description: "Request an incoming port inside supported VPN tunnels.",
    tab: "privacy",
    adminOnly: true,
    kind: "boolean",
    advanced: true,
    help: {
      summary: "Requests port forwarding strictly inside your VPN tunnel (never on Direct Connection).",
      recommended: "Enable if your VPN provider supports port forwarding.",
    },
  },
  {
    key: "vpnNatPmpGateway",
    label: "VPN Gateway IP (Optional)",
    description: "Optional VPN gateway address (auto-detected if blank).",
    tab: "privacy",
    adminOnly: true,
    kind: "text",
    advanced: true,
    help: {
      summary: "Override the port-forwarding gateway IP inside your VPN subnet.",
      recommended: "Leave blank unless auto-detection fails.",
    },
  },
  {
    key: "defaultSavePath",
    label: "Default Download Folder",
    description: "Pre-selected folder when adding new downloads. Must be an approved download folder.",
    tab: "downloads",
    adminOnly: true,
    kind: "text",
    help: {
      summary: "Folder pre-selected in Add Torrent and used for magnet or .torrent links.",
      whyItProtects: "Diskrete only writes to folders you explicitly approve.",
    },
  },
  {
    key: "stagingDir",
    label: "Quarantine Staging Folder",
    description: "Temporary folder for checking downloads before moving to your library.",
    tab: "downloads",
    adminOnly: true,
    kind: "text",
    advanced: true,
    help: {
      summary: "Holds in-progress and flagged files before moving them to your final folder.",
      whyItProtects: "Keeps unverified files out of your media library until safety checks pass.",
    },
  },
  {
    key: "approvedSaveRoots",
    label: "Approved Download Folders",
    description: "Folders where Diskrete is allowed to save downloads on this PC (applies to both this desktop app and paired remote devices).",
    tab: "downloads",
    adminOnly: true,
    kind: "string_list",
    help: {
      summary: "Only folders on this list can be used to save downloads, create torrents, or move files. On desktop, use Add Folder... or Remove to manage folders.",
      whyItProtects: "Stops the UI or any paired remote device from writing files to unapproved locations on your system.",
    },
  },
  {
    key: "preStartSpaceCheck",
    label: "Check Free Disk Space",
    description: "Verify enough free space is available before starting a download.",
    tab: "downloads",
    adminOnly: true,
    kind: "boolean",
    advanced: true,
    help: {
      summary: "Checks available disk space before starting transfers.",
      recommended: "Enabled.",
    },
  },
  {
    key: "minFreeSpaceReserveMiB",
    label: "Minimum Free Space Buffer (MB)",
    description: "Pause downloads if free disk space drops below this amount.",
    tab: "downloads",
    adminOnly: true,
    kind: "number",
    advanced: true,
    help: {
      summary: "Disk buffer in MB preserved before downloads pause.",
    },
  },
  {
    key: "allowStandardRemoteDeleteFiles",
    label: "Allow Remote File Deletion",
    description: "Let Standard Remote sessions delete downloaded files from disk.",
    tab: "downloads",
    adminOnly: true,
    kind: "boolean",
    advanced: true,
    help: {
      summary: "Lets Standard Remote sessions delete payload files when removing a torrent.",
      recommended: "Disabled.",
    },
  },
  {
    key: "autoTmmEnabled",
    label: "Auto-Move by Category",
    description: "Move files automatically when a download's category changes.",
    tab: "downloads",
    adminOnly: false,
    kind: "boolean",
    advanced: true,
    help: {
      summary: "Moves completed downloads when category folders change.",
    },
  },
  {
    key: "maxDownloadKiBps",
    label: "Max Download Rate (KB/s)",
    description: "Global download cap in KB/s (0 = unlimited).",
    tab: "speed",
    adminOnly: false,
    kind: "number",
    help: {
      summary: "Upper download limit across active torrents in KB/s.",
    },
  },
  {
    key: "maxUploadKiBps",
    label: "Max Upload Rate (KB/s)",
    description: "Global upload cap in KB/s (0 = unlimited).",
    tab: "speed",
    adminOnly: false,
    kind: "number",
    help: {
      summary: "Upper upload limit across seeding torrents in KB/s.",
    },
  },
  {
    key: "maxActiveDownloads",
    label: "Max Active Downloads",
    description: "Maximum torrents downloading at the same time.",
    tab: "speed",
    adminOnly: false,
    kind: "number",
    advanced: true,
    help: {
      summary: "Queued torrents start automatically as slots open.",
    },
  },
  {
    key: "maxActiveSeeds",
    label: "Max Active Seeds",
    description: "Maximum completed torrents seeding at the same time.",
    tab: "speed",
    adminOnly: false,
    kind: "number",
    advanced: true,
    help: {
      summary: "Limits concurrent active seeds.",
    },
  },
  {
    key: "preferLowSeedTorrents",
    label: "Prefer Low-Seed Torrents",
    description: "Give upload slots to torrents with fewer available seeders first.",
    tab: "speed",
    adminOnly: false,
    kind: "boolean",
    advanced: true,
    help: {
      summary: "Prioritizes scarce swarms first.",
    },
  },
  {
    key: "maxShareRatio",
    label: "Default Max Share Ratio",
    description: "Pause seeding after reaching this upload ratio (0 = unlimited).",
    tab: "speed",
    adminOnly: false,
    kind: "number",
    advanced: true,
    help: {
      summary: "Stops seeding once uploaded bytes reach this multiple of total size.",
    },
  },
  {
    key: "maxSeedMinutes",
    label: "Default Max Seed Minutes",
    description: "Pause seeding after this many minutes (0 = unlimited).",
    tab: "speed",
    adminOnly: false,
    kind: "number",
    advanced: true,
    help: {
      summary: "Maximum seeding time per torrent in minutes.",
    },
  },
  {
    key: "dormantLightSeedSecs",
    label: "Idle Seeding Memory Saver (sec)",
    description: "Free extra memory from idle seeds with no peers after this delay.",
    tab: "speed",
    adminOnly: true,
    kind: "number",
    advanced: true,
    help: {
      summary: "Reduces memory usage while idle seeds wait for peers.",
    },
  },
  {
    key: "lanHttpsEnabled",
    label: "Enable Local Network Remote Access",
    description: "Allow encrypted remote control from your phone or local browser (off by default).",
    tab: "remote",
    adminOnly: true,
    kind: "boolean",
    help: {
      summary: "Listens over HTTPS on one local IP address for paired devices.",
      recommended: "Leave off unless using Phone Pairing or Remote Web UI.",
    },
  },
  {
    key: "lanBindIp",
    label: "Local Network IP Address",
    description: "Specific local IP address to listen on (cannot be 0.0.0.0).",
    tab: "remote",
    adminOnly: true,
    kind: "text",
    help: {
      summary: "Restricts remote access to a single local network address.",
      whyItProtects: "Blocks wildcard addresses like 0.0.0.0 or ::.",
    },
  },
  {
    key: "lanBindPort",
    label: "Remote Access Port",
    description: "Port used for encrypted local remote access.",
    tab: "remote",
    adminOnly: true,
    kind: "number",
    help: {
      summary: "Port used by the remote web UI and phone pairing.",
    },
  },
  {
    key: "lanMdnsHostname",
    label: "Local Hostname (.local)",
    description: "Optional .local hostname included in the local TLS certificate.",
    tab: "remote",
    adminOnly: true,
    kind: "text",
    advanced: true,
    help: {
      summary: "Local .local name allowed when connecting on your LAN.",
    },
  },
  {
    key: "baseUrlSubpath",
    label: "Reverse Proxy Path Prefix",
    description: "Optional URL path prefix if hosted behind a reverse proxy.",
    tab: "remote",
    adminOnly: true,
    kind: "text",
    advanced: true,
    help: {
      summary: "Path prefix stripped from incoming reverse-proxy requests.",
    },
  },
  {
    key: "trustedProxyCidrs",
    label: "Trusted Reverse Proxy Subnets",
    description: "Proxy IP ranges trusted to forward client addresses.",
    tab: "remote",
    adminOnly: true,
    kind: "text",
    advanced: true,
    help: {
      summary: "Comma-separated CIDR ranges trusted for Forwarded headers.",
      whyItProtects: "Ignores spoofed client IP headers from untrusted hosts.",
    },
  },
  {
    key: "watchFolders",
    label: "Watch Folders",
    description: "Folders checked automatically for new .torrent files.",
    tab: "automation",
    adminOnly: true,
    kind: "text",
    advanced: true,
    help: {
      summary: "Comma-separated folders watched for new .torrent files.",
    },
  },
  {
    key: "rssPollIntervalSecs",
    label: "RSS Check Interval (seconds)",
    description: "Seconds between RSS feed checks inside your tunnel.",
    tab: "automation",
    adminOnly: true,
    kind: "number",
    advanced: true,
    help: {
      summary: "Interval between RSS checks inside your active network route.",
    },
  },
  {
    key: "altSpeedScheduleEnabled",
    label: "Alternate Speed Schedule",
    description: "Use scheduled speed limits during configured hours.",
    tab: "automation",
    adminOnly: false,
    kind: "boolean",
    advanced: true,
    help: {
      summary: "Applies your weekly bandwidth schedule.",
    },
  },
  {
    key: "externalHookProgram",
    label: "On-Completion Program",
    description: "Program run directly when a download finishes (never via a shell).",
    tab: "automation",
    adminOnly: true,
    kind: "text",
    help: {
      summary: "Executable launched directly with safe arguments when a download completes.",
      whyItProtects: "Skips the system shell so torrent names cannot inject commands.",
    },
  },
  {
    key: "externalHookArgs",
    label: "Program Arguments",
    description: "Arguments passed to the program ({name}, {save_path}).",
    tab: "automation",
    adminOnly: true,
    kind: "string_list",
    advanced: true,
    help: {
      summary: "Comma-separated arguments passed safely to the program.",
    },
  },
];

const HOOK_KEYS = new Set<keyof AppSettings>([
  "watchFolders",
  "rssPollIntervalSecs",
  "altSpeedScheduleEnabled",
  "externalHookProgram",
  "externalHookArgs",
]);

export function cloneSettings(src: AppSettings): AppSettings {
  return {
    ...src,
    approvedSaveRoots: [...src.approvedSaveRoots],
    externalHookArgs: [...src.externalHookArgs],
  };
}

function areValuesEqual(a: unknown, b: unknown): boolean {
  if (Array.isArray(a) && Array.isArray(b)) {
    return a.length === b.length && a.every((v, idx) => v === b[idx]);
  }
  return a === b;
}

export function computeDirtyKeys(committed: AppSettings, draft: AppSettings): Array<keyof AppSettings> {
  const keys = Object.keys(committed) as Array<keyof AppSettings>;
  const dirty: Array<keyof AppSettings> = [];
  for (const key of keys) {
    if (!areValuesEqual(committed[key], draft[key])) {
      dirty.push(key);
    }
  }
  return dirty;
}

export function validateSettingsDraft(draft: AppSettings): string[] {
  const errors: string[] = [];

  if (draft.compartmentMode === "vpn_interface" && !draft.vpnInterfaceName.trim()) {
    errors.push("Enter a VPN interface name when VPN Adapter is selected.");
  }
  if (
    !Number.isFinite(draft.socks5Port) ||
    draft.socks5Port < 1 ||
    draft.socks5Port > 65535 ||
    !Number.isInteger(draft.socks5Port)
  ) {
    errors.push("SOCKS5 Proxy Port must be between 1 and 65535.");
  }
  if (draft.compartmentMode === "socks5_proxy") {
    if (!draft.socks5Host.trim()) {
      errors.push("SOCKS5 Proxy Host cannot be empty.");
    }
  }
  if (draft.compartmentMode === "i2p_sam" && !draft.i2pSamEndpoint.trim()) {
    errors.push("I2P Bridge Address cannot be empty.");
  }
  if (
    (draft.dnsPolicy === "bound_doh" || draft.dnsPolicy === "bound_dot") &&
    !draft.dohOrDotEndpoints.trim()
  ) {
    errors.push("Enter at least one encrypted DNS server for DoH or DoT.");
  }
  if (
    !Number.isFinite(draft.lanBindPort) ||
    draft.lanBindPort < 1 ||
    draft.lanBindPort > 65535 ||
    !Number.isInteger(draft.lanBindPort)
  ) {
    errors.push("Remote Access Port must be between 1 and 65535.");
  }
  if (draft.lanHttpsEnabled) {
    const ip = draft.lanBindIp.trim();
    if (!ip || ip === "0.0.0.0" || ip === "::" || ip === "[::]") {
      errors.push("Local Network IP Address cannot be 0.0.0.0 or ::; enter a specific local IP.");
    }
  }
  if (
    draft.baseUrlSubpath.includes("@") ||
    draft.baseUrlSubpath.includes("?") ||
    draft.baseUrlSubpath.includes("#")
  ) {
    errors.push("Reverse Proxy Path Prefix must not contain '@', '?', or '#'.");
  }
  if (!Number.isFinite(draft.minFreeSpaceReserveMiB) || draft.minFreeSpaceReserveMiB < 0) {
    errors.push("Minimum free space buffer cannot be negative.");
  }
  if (
    !Number.isFinite(draft.maxDownloadKiBps) ||
    draft.maxDownloadKiBps < 0 ||
    !Number.isFinite(draft.maxUploadKiBps) ||
    draft.maxUploadKiBps < 0
  ) {
    errors.push("Speed limits cannot be negative.");
  }
  if (
    !Number.isFinite(draft.maxActiveDownloads) ||
    draft.maxActiveDownloads < 0 ||
    !Number.isFinite(draft.maxActiveSeeds) ||
    draft.maxActiveSeeds < 0 ||
    !Number.isFinite(draft.maxShareRatio) ||
    draft.maxShareRatio < 0 ||
    !Number.isFinite(draft.maxSeedMinutes) ||
    draft.maxSeedMinutes < 0 ||
    !Number.isFinite(draft.dormantLightSeedSecs) ||
    draft.dormantLightSeedSecs < 0
  ) {
    errors.push("Queue, ratio, and idle seeding limits must be non-negative numbers.");
  }
  if (!Number.isFinite(draft.rssPollIntervalSecs) || draft.rssPollIntervalSecs < 0) {
    errors.push("RSS check interval must be a non-negative number.");
  }

  return errors;
}

export interface TransactionalSettingsStore {
  committed: AppSettings;
  draft: AppSettings;
  dirtyKeys: Array<keyof AppSettings>;
  validationErrors: string[];
}

export function createSettingsStoreState(
  initial: AppSettings = DEFAULT_APP_SETTINGS,
): TransactionalSettingsStore {
  const base = cloneSettings(initial);
  return {
    committed: base,
    draft: cloneSettings(base),
    dirtyKeys: [],
    validationErrors: [],
  };
}

export function updateSettingsDraft<K extends keyof AppSettings>(
  state: TransactionalSettingsStore,
  key: K,
  value: AppSettings[K],
): TransactionalSettingsStore {
  const nextDraft = cloneSettings(state.draft);
  nextDraft[key] = (Array.isArray(value) ? [...value] : value) as AppSettings[K];
  return {
    committed: state.committed,
    draft: nextDraft,
    dirtyKeys: computeDirtyKeys(state.committed, nextDraft),
    validationErrors: [],
  };
}

export function cancelSettingsDraft(
  state: TransactionalSettingsStore,
): TransactionalSettingsStore {
  return {
    committed: state.committed,
    draft: cloneSettings(state.committed),
    dirtyKeys: [],
    validationErrors: [],
  };
}

export async function commitSettingsDraft(
  state: TransactionalSettingsStore,
  transport: ControlTransport,
  canManageAdminSettings: boolean,
  canUseCustomSavePath = true,
): Promise<
  | {
      ok: true;
      nextState: TransactionalSettingsStore;
      restartRequired?: boolean;
      respawnRequired?: boolean;
    }
  | {
      ok: false;
      errors: string[];
      nextState?: TransactionalSettingsStore;
      restartRequired?: boolean;
      respawnRequired?: boolean;
    }
> {
  if (!canManageAdminSettings) {
    return {
      ok: false,
      errors: ["Insufficient RBAC scope: Admin privileges are required to modify daemon settings."],
    };
  }

  const errors = validateSettingsDraft(state.draft);
  if (errors.length > 0) {
    return { ok: false, errors };
  }

  const dirty = computeDirtyKeys(state.committed, state.draft);
  if (dirty.length === 0) {
    return { ok: true, nextState: state };
  }

  const networkPatch: Partial<AppSettings> = {};
  const hooksPatch: Partial<AppSettings> = {};
  let hasNetwork = false;
  let hasHooks = false;

  for (const key of dirty) {
    if (key === "approvedSaveRoots" && !canUseCustomSavePath) {
      continue;
    }
    if (HOOK_KEYS.has(key)) {
      (hooksPatch as Record<string, unknown>)[key] = state.draft[key];
      hasHooks = true;
    } else {
      (networkPatch as Record<string, unknown>)[key] = state.draft[key];
      hasNetwork = true;
    }
  }

  if (!hasNetwork && !hasHooks) {
    const errMsg = "Approved download folders cannot be edited as plain text in this session. On Diskrete Desktop, use Add Folder... or Remove to confirm changes in a system dialog, or sign in with Admin access.";
    return {
      ok: false,
      errors: [errMsg],
      nextState: {
        committed: cloneSettings(state.committed),
        draft: cloneSettings(state.draft),
        dirtyKeys: dirty,
        validationErrors: [errMsg],
      },
    };
  }

  const committedNext = cloneSettings(state.committed);
  const applyCommittedPatch = (patch: Partial<AppSettings>) => {
    for (const [k, v] of Object.entries(patch) as Array<
      [keyof AppSettings, AppSettings[keyof AppSettings]]
    >) {
      if (v !== undefined) {
        (committedNext as unknown as Record<string, unknown>)[k] = Array.isArray(v) ? [...v] : v;
      }
    }
  };

  let restartRequired = false;
  let respawnRequired = false;
  if (hasNetwork) {
    try {
      const resp = await transport.updateAdminNetwork(networkPatch);
      if (resp.restart_required) {
        restartRequired = true;
      }
      if (resp.respawn_required) {
        respawnRequired = true;
      }
      applyCommittedPatch(networkPatch);
    } catch (err) {
      const msg = err instanceof Error ? err.message : "Failed to save network settings.";
      return {
        ok: false,
        errors: [msg],
      };
    }
  }
  if (hasHooks) {
    try {
      await transport.updateAdminHooks(hooksPatch);
      applyCommittedPatch(hooksPatch);
    } catch (err) {
      const msg = err instanceof Error ? err.message : "Failed to save automation settings.";
      const nextDraft = cloneSettings(state.draft);
      const remainingDirty = computeDirtyKeys(committedNext, nextDraft);
      return {
        ok: false,
        errors: [msg],
        restartRequired,
        respawnRequired,
        nextState: {
          committed: committedNext,
          draft: nextDraft,
          dirtyKeys: remainingDirty,
          validationErrors: [msg],
        },
      };
    }
  }

  const nextDraft = cloneSettings(state.draft);
  const remainingDirty = computeDirtyKeys(committedNext, nextDraft);
  return {
    ok: true,
    restartRequired,
    respawnRequired,
    nextState: {
      committed: committedNext,
      draft: nextDraft,
      dirtyKeys: remainingDirty,
      validationErrors: [],
    },
  };
}
