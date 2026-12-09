import type { SandboxDiagnosticsView } from "./api";

export type CompartmentMode =
  | "vpn_interface"
  | "socks5_proxy"
  | "i2p_sam"
  | "clearnet";

export type DnsPolicyMode =
  | "interface_dns_only"
  | "bound_doh"
  | "bound_dot"
  | "proxy_remote_only";

export type EncryptionPolicyMode = "required" | "preferred" | "disabled";

export type AddressFamilyMode = "auto" | "ipv4_only" | "ipv6_only";

export interface AppSettings {
  // Privacy & Network
  compartmentMode: CompartmentMode;
  vpnInterfaceName: string;
  strictKillSwitch: boolean;
  suppressV6IfV4Only: boolean;
  addressFamily: AddressFamilyMode;
  dnsPolicy: DnsPolicyMode;
  dohOrDotEndpoints: string;
  socks5Host: string;
  socks5Port: number;
  socks5Username: string;
  socks5ProxyHostnames: boolean;
  socks5UdpAssociate: boolean;
  socks5BindInterface: string;
  i2pSamEndpoint: string;
  stealthMode: boolean;
  encryptionPolicy: EncryptionPolicyMode;
  bep27PrivateLockdown: boolean;
  vpnNatPmpEnabled: boolean;
  vpnNatPmpGateway: string;

  // Downloads & Save Roots
  defaultSavePath: string;
  stagingDir: string;
  approvedSaveRoots: string[];
  preStartSpaceCheck: boolean;
  minFreeSpaceReserveMiB: number;
  allowStandardRemoteDeleteFiles: boolean;
  autoTmmEnabled: boolean;

  // Speed & Queue
  maxDownloadKiBps: number;
  maxUploadKiBps: number;
  maxActiveDownloads: number;
  maxActiveSeeds: number;
  preferLowSeedTorrents: boolean;
  maxShareRatio: number;
  maxSeedMinutes: number;
  dormantLightSeedSecs: number;

  // Remote Access & Pairing
  lanHttpsEnabled: boolean;
  lanBindIp: string;
  lanBindPort: number;
  lanMdnsHostname: string;
  baseUrlSubpath: string;
  trustedProxyCidrs: string;

  // Automation
  watchFolders: string;
  rssPollIntervalSecs: number;
  altSpeedScheduleEnabled: boolean;
  externalHookProgram: string;
  externalHookArgs: string[];
}

export type SettingsTabId =
  | "privacy"
  | "downloads"
  | "speed"
  | "remote"
  | "automation"
  | "appearance"
  | "updates"
  | "all";

export interface LeakCheckStep {
  id: string;
  title: string;
  status: "pass" | "fail" | "warn";
  detail: string;
  remediation?: string;
}

export interface LeakSelfTestReport {
  timestampIso: string;
  overall: "pass" | "warn" | "fail";
  leakedClearnetBytes?: number | null;
  egressSummary: string;
  sandboxTiers?: SandboxDiagnosticsView | null;
  steps: LeakCheckStep[];
}

export const DEFAULT_APP_SETTINGS: AppSettings = {
  compartmentMode: "vpn_interface",
  vpnInterfaceName: "wg-vpn0",
  strictKillSwitch: true,
  suppressV6IfV4Only: true,
  addressFamily: "auto",
  dnsPolicy: "interface_dns_only",
  dohOrDotEndpoints: "",
  socks5Host: "127.0.0.1",
  socks5Port: 1080,
  socks5Username: "",
  socks5ProxyHostnames: true,
  socks5UdpAssociate: true,
  socks5BindInterface: "",
  i2pSamEndpoint: "127.0.0.1:7656",
  stealthMode: true,
  encryptionPolicy: "required",
  bep27PrivateLockdown: true,
  vpnNatPmpEnabled: false,
  vpnNatPmpGateway: "",

  defaultSavePath: "/downloads",
  stagingDir: "",
  approvedSaveRoots: ["/downloads", "/media/movies", "/media/tv"],
  preStartSpaceCheck: true,
  minFreeSpaceReserveMiB: 1024,
  allowStandardRemoteDeleteFiles: false,
  autoTmmEnabled: false,

  maxDownloadKiBps: 0,
  maxUploadKiBps: 0,
  maxActiveDownloads: 5,
  maxActiveSeeds: 100,
  preferLowSeedTorrents: true,
  maxShareRatio: 2.0,
  maxSeedMinutes: 0,
  dormantLightSeedSecs: 300,

  lanHttpsEnabled: false,
  lanBindIp: "192.168.1.50",
  lanBindPort: 8443,
  lanMdnsHostname: "diskrete.local",
  baseUrlSubpath: "",
  trustedProxyCidrs: "",

  watchFolders: "",
  rssPollIntervalSecs: 900,
  altSpeedScheduleEnabled: false,
  externalHookProgram: "",
  externalHookArgs: [],
};
