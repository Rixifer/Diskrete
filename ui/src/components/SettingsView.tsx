import React, { useCallback, useEffect, useMemo, useRef, useState } from "react";
import "../styles/settings-view.css";
import type { RbacCapabilities } from "../security/rbac";
import {
  SETTING_CATALOG,
  type SettingDescriptor,
  type TransactionalSettingsStore,
} from "../state/settingsStore";
import {
  ACCENT_PALETTES,
  WORKSPACE_THEMES,
  type AccentPaletteId,
  type ProgressDisplayMode,
  type UiDensity,
  type UiPreferences,
  type WorkspaceThemeId,
} from "../state/uiPreferences";
import type { ControlTransport } from "../transport/ControlTransport";
import type {
  AutomationSchedulePatch,
  AutomationScheduleResponse,
  DetectedInterfaceInfo,
  LocalScannerInfo,
  RbacScope,
  UpdateStatusSnapshot,
} from "../types/api";
import type { AppSettings, LeakSelfTestReport, SettingsTabId } from "../types/settings";
import {
  buildEmptyGrid,
  buildNightlyGrid,
  buildWorkdayGrid,
  localHourGridToUtc,
  utcHourGridToLocal,
  WEEKDAY_LABELS,
} from "../utils/scheduleGrid";
import { formatScopeLabel } from "../utils/format";
import { HelpTip } from "./HelpTip";
import { LifecycleSettingsSection } from "./LifecycleSettingsSection";
import { UpdatesSettingsSection } from "./UpdatesSettingsSection";

export interface SettingsViewProps {
  store: TransactionalSettingsStore;
  transport: ControlTransport;
  capabilities: RbacCapabilities;
  sessionScope?: RbacScope | null;
  detectedInterfaces?: DetectedInterfaceInfo[];
  localScanner?: LocalScannerInfo | null;
  lastLeakReport?: LeakSelfTestReport | null;
  scheduleInfo?: AutomationScheduleResponse | null;
  uiPrefs?: UiPreferences;
  onUpdateTheme?: (theme: WorkspaceThemeId) => void;
  onUpdateAccent?: (accent: AccentPaletteId) => void;
  onUpdateDensity?: (density: UiDensity) => void;
  onUpdateProgressDisplay?: (mode: ProgressDisplayMode) => void;
  onUpdateCloseToTray?: (enabled: boolean) => void;
  onUpdateNotifyOnComplete?: (enabled: boolean) => void;
  onUpdateMaskNotifications?: (enabled: boolean) => void;
  onSaveSchedule?: (patch: AutomationSchedulePatch) => Promise<void> | void;
  onExportDiagnostics?: () => Promise<void> | void;
  onRefreshInterfaces?: () => Promise<void> | void;
  onApprovedRootAuthorized?: (root: string) => void;
  onApprovedRootsReplaced?: (roots: string[]) => void;
  onUpdateField: <K extends keyof AppSettings>(key: K, value: AppSettings[K]) => void;
  onCancel: () => void;
  onApply: () => Promise<void>;
  onOpenPhonePairing: () => void;
  onOpenLeakSelfTest: () => void;
  onOpenDebugLogs?: () => void;
  debugModeEnabled?: boolean;
  onOpenMigration?: () => void;
  onOpenOrphanSweeper?: () => void;
  onShutdownDaemon: () => Promise<void>;
  onNotify?: (message: string, tone?: "info" | "success" | "warn") => void;
  applying: boolean;
  statusMessage: string | null;
  errorMessages: string[];
  externalSearchQuery?: string;
  onExternalSearchChange?: (query: string) => void;
  canApplyInPlaceUpdate?: boolean;
  onUpdateSnapshotChange?: (snapshot: UpdateStatusSnapshot) => void;
  requestedTab?: { tab: SettingsTabId; nonce: number } | null;
}

interface TabMeta {
  id: SettingsTabId;
  label: string;
  subtitle: string;
}

const TABS: TabMeta[] = [
  {
    id: "privacy",
    label: "Privacy & Network",
    subtitle: "Tunnel binding, kill-switch behavior, DNS isolation, and peer obfuscation.",
  },
  {
    id: "downloads",
    label: "Downloads & Folders",
    subtitle: "Default download folder, approved download folders, staging quarantine, and client migration.",
  },
  {
    id: "speed",
    label: "Speed & Queue",
    subtitle: "Bandwidth limits, active queue slots, and weekly Alt-Speed scheduling.",
  },
  {
    id: "remote",
    label: "Remote Access & Pairing",
    subtitle: "Encrypted LAN web remote access, proxy trust boundaries, and daemon controls.",
  },
  {
    id: "automation",
    label: "Automation",
    subtitle: "Disk space safeguards, unregistered tracker rules, watch folders, and hooks.",
  },
  {
    id: "appearance",
    label: "Appearance",
    subtitle: "Workspace theme, accent palette, ledger density, and local tray behavior.",
  },
  {
    id: "updates",
    label: "Updates",
    subtitle: "Signed release checks, Ed25519 verification, and staged in-place restarts.",
  },
  {
    id: "all",
    label: "All Settings",
    subtitle: "Full searchable catalog across every network, storage, queue, and hook option.",
  },
];

const SettingsTabIcon: React.FC<{ tabId: SettingsTabId }> = ({ tabId }) => {
  switch (tabId) {
    case "privacy":
      return (
        <svg className="settings-nav-icon" viewBox="0 0 16 16" fill="none" aria-hidden="true">
          <path
            d="M8 1.75L13 3.75V7.6C13 10.95 10.88 13.72 8 14.5C5.12 13.72 3 10.95 3 7.6V3.75L8 1.75Z"
            stroke="currentColor"
            strokeWidth="1.4"
            strokeLinejoin="round"
          />
          <path
            d="M5.9 8.1L7.35 9.55L10.35 6.4"
            stroke="currentColor"
            strokeWidth="1.4"
            strokeLinecap="round"
            strokeLinejoin="round"
          />
        </svg>
      );
    case "downloads":
      return (
        <svg className="settings-nav-icon" viewBox="0 0 16 16" fill="none" aria-hidden="true">
          <path
            d="M2.25 4.25C2.25 3.42 2.92 2.75 3.75 2.75H6.4L7.75 4.25H12.25C13.08 4.25 13.75 4.92 13.75 5.75V11.75C13.75 12.58 13.08 13.25 12.25 13.25H3.75C2.92 13.25 2.25 12.58 2.25 11.75V4.25Z"
            stroke="currentColor"
            strokeWidth="1.4"
            strokeLinejoin="round"
          />
        </svg>
      );
    case "speed":
      return (
        <svg className="settings-nav-icon" viewBox="0 0 16 16" fill="none" aria-hidden="true">
          <path
            d="M3 11.5A5.75 5.75 0 1 1 13 11.5"
            stroke="currentColor"
            strokeWidth="1.4"
            strokeLinecap="round"
          />
          <path
            d="M8 8.75L10.85 5.9"
            stroke="currentColor"
            strokeWidth="1.4"
            strokeLinecap="round"
          />
          <circle cx="8" cy="9" r="1.15" fill="currentColor" />
        </svg>
      );
    case "remote":
      return (
        <svg className="settings-nav-icon" viewBox="0 0 16 16" fill="none" aria-hidden="true">
          <rect
            x="2.25"
            y="3"
            width="7.5"
            height="10"
            rx="1.5"
            stroke="currentColor"
            strokeWidth="1.4"
          />
          <rect
            x="7.5"
            y="5.75"
            width="6.25"
            height="7.25"
            rx="1.25"
            fill="var(--surface)"
            stroke="currentColor"
            strokeWidth="1.4"
          />
        </svg>
      );
    case "automation":
      return (
        <svg className="settings-nav-icon" viewBox="0 0 16 16" fill="none" aria-hidden="true">
          <circle cx="8" cy="8" r="5.5" stroke="currentColor" strokeWidth="1.4" />
          <path
            d="M8 4.8V8.15L10.35 9.5"
            stroke="currentColor"
            strokeWidth="1.4"
            strokeLinecap="round"
            strokeLinejoin="round"
          />
        </svg>
      );
    case "appearance":
      return (
        <svg className="settings-nav-icon" viewBox="0 0 16 16" fill="none" aria-hidden="true">
          <circle cx="8" cy="8" r="5.5" stroke="currentColor" strokeWidth="1.4" />
          <circle cx="6.2" cy="6.6" r="0.9" fill="currentColor" />
          <circle cx="9.8" cy="6.6" r="0.9" fill="currentColor" />
          <circle cx="8" cy="10.2" r="1.1" fill="currentColor" />
        </svg>
      );
    case "updates":
      return (
        <svg className="settings-nav-icon" viewBox="0 0 16 16" fill="none" aria-hidden="true">
          <path
            d="M8 2.5V9.8M8 9.8L5.3 7.1M8 9.8L10.7 7.1"
            stroke="currentColor"
            strokeWidth="1.4"
            strokeLinecap="round"
            strokeLinejoin="round"
          />
          <path
            d="M3 11.75V12.25C3 12.8 3.45 13.25 4 13.25H12C12.55 13.25 13 12.8 13 12.25V11.75"
            stroke="currentColor"
            strokeWidth="1.4"
            strokeLinecap="round"
          />
        </svg>
      );
    case "all":
      return (
        <svg className="settings-nav-icon" viewBox="0 0 16 16" fill="none" aria-hidden="true">
          <path
            d="M3 4.5H13M3 8H13M3 11.5H13"
            stroke="currentColor"
            strokeWidth="1.4"
            strokeLinecap="round"
          />
        </svg>
      );
  }
};

const NumberSettingInput: React.FC<{
  id: string;
  value: number;
  disabled: boolean;
  onCommit: (next: number) => void;
}> = ({ id, value, disabled, onCommit }) => {
  const [text, setText] = useState<string>(() => String(value));

  useEffect(() => {
    setText(String(value));
  }, [value]);

  return (
    <input
      id={id}
      type="number"
      disabled={disabled}
      value={text}
      onChange={(e) => {
        const raw = e.target.value;
        setText(raw);
        if (raw.trim() === "") {
          return;
        }
        const parsed = Number(raw);
        if (Number.isFinite(parsed)) {
          onCommit(parsed);
        }
      }}
      onBlur={() => {
        if (text.trim() === "") {
          setText("0");
          onCommit(0);
        } else {
          setText(String(value));
        }
      }}
    />
  );
};

interface AppearanceLivePreviewProps {
  theme: WorkspaceThemeId;
  accent: AccentPaletteId;
  density: UiDensity;
  progressDisplay: ProgressDisplayMode;
}

const AppearanceLivePreview: React.FC<AppearanceLivePreviewProps> = ({
  theme,
  accent,
  density,
  progressDisplay,
}) => {
  const themeLabel = WORKSPACE_THEMES.find((item) => item.id === theme)?.label ?? "Obsidian";
  const accentLabel = ACCENT_PALETTES.find((item) => item.id === accent)?.label ?? "Antique Gold";
  const densityLabel = density === "comfortable" ? "Comfortable" : "Compact";

  return (
    <div className="settings-card appearance-card">
      <div className="appearance-preview-head">
        <div className="appearance-block-head">
          <span className="setting-label">Live Workspace Preview</span>
          <p className="setting-desc">
            Updates immediately as you switch theme, accent, density, or progress format.
          </p>
        </div>
        <span className="appearance-preview-summary tabular-nums">
          {themeLabel} · {accentLabel} · {densityLabel}
        </span>
      </div>

      <div
        className="appearance-live-preview"
        data-testid="appearance-live-preview"
        data-preview-theme={theme}
        data-preview-accent={accent}
        data-preview-density={density}
        data-preview-progress={progressDisplay}
        aria-hidden="true"
      >
        <div className="pv-topbar">
          <span className="pv-brand">
            <span className="pv-brand-dot" />
            <span>Diskrete</span>
          </span>
          <span className="pv-nav-pills">
            <span className="pv-nav-pill is-active">Downloads</span>
            <span className="pv-nav-pill">Settings</span>
          </span>
          <span className="pv-cta">+ Add</span>
        </div>

        <div className="pv-body">
          <div className="pv-rail">
            <div className="pv-dial">4.0</div>
            <div className="pv-rail-line is-active" />
            <div className="pv-rail-line" />
            <div className="pv-rail-line" />
          </div>

          <div className="pv-ledger">
            <div className="pv-row">
              <span className="pv-row-name">Nature.Documentary.2026.2160p</span>
              <span className="pv-row-state">Downloading</span>
              {progressDisplay === "ratio" ? (
                <span className="pv-progress-ratio">2.9 / 4.5 GB</span>
              ) : (
                <span className="pv-progress-bar">
                  <span className="pv-progress-fill" style={{ width: "64%", display: "block" }} />
                </span>
              )}
              <span className="pv-row-speed">4.01 MB/s</span>
            </div>

            <div className="pv-row">
              <span className="pv-row-name">Ubuntu-26.04-Desktop-amd64.iso</span>
              <span className="pv-row-state is-seeding">Seeding</span>
              {progressDisplay === "ratio" ? (
                <span className="pv-progress-ratio">3.4 / 3.4 GB</span>
              ) : (
                <span className="pv-progress-bar">
                  <span className="pv-progress-fill" style={{ width: "100%", display: "block" }} />
                </span>
              )}
              <span className="pv-row-speed">1.76 MB/s</span>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
};

function isContextuallyRelevant(desc: SettingDescriptor, draft: AppSettings): boolean {
  if (desc.tab === "remote") {
    switch (desc.key) {
      case "lanBindIp":
      case "lanBindPort":
      case "lanMdnsHostname":
      case "baseUrlSubpath":
      case "trustedProxyCidrs":
        return draft.lanHttpsEnabled;
      default:
        return true;
    }
  }
  if (desc.tab !== "privacy") {
    return true;
  }
  switch (desc.key) {
    case "vpnInterfaceName":
    case "strictKillSwitch":
    case "suppressV6IfV4Only":
      return draft.compartmentMode === "vpn_interface";
    case "socks5Host":
    case "socks5Port":
    case "socks5Username":
    case "socks5ProxyHostnames":
    case "socks5UdpAssociate":
    case "socks5BindInterface":
      return draft.compartmentMode === "socks5_proxy";
    case "i2pSamEndpoint":
      return draft.compartmentMode === "i2p_sam";
    case "dohOrDotEndpoints":
      return draft.dnsPolicy === "bound_doh" || draft.dnsPolicy === "bound_dot";
    default:
      return true;
  }
}

const HOURS_24 = Array.from({ length: 24 }, (_, hr) => hr);

export const SettingsView: React.FC<SettingsViewProps> = ({
  store,
  transport,
  capabilities,
  sessionScope = null,
  detectedInterfaces = [],
  localScanner: _localScanner = null,
  lastLeakReport = null,
  scheduleInfo = null,
  uiPrefs,
  onUpdateTheme,
  onUpdateAccent,
  onUpdateDensity,
  onUpdateProgressDisplay,
  onUpdateCloseToTray,
  onUpdateNotifyOnComplete,
  onUpdateMaskNotifications,
  onSaveSchedule,
  onExportDiagnostics,
  onRefreshInterfaces,
  onApprovedRootAuthorized,
  onApprovedRootsReplaced,
  onUpdateField,
  onCancel,
  onApply,
  onOpenPhonePairing,
  onOpenLeakSelfTest,
  onOpenDebugLogs,
  debugModeEnabled = false,
  onOpenMigration,
  onOpenOrphanSweeper,
  onShutdownDaemon,
  onNotify,
  applying,
  statusMessage,
  errorMessages,
  externalSearchQuery,
  onExternalSearchChange,
  canApplyInPlaceUpdate,
  onUpdateSnapshotChange,
  requestedTab,
}) => {
  const [activeTab, setActiveTab] = useState<SettingsTabId>(() => requestedTab?.tab ?? "privacy");
  const [localSearchQuery, setLocalSearchQuery] = useState("");
  const searchQuery = externalSearchQuery ?? localSearchQuery;
  const setSearchQuery = onExternalSearchChange ?? setLocalSearchQuery;

  useEffect(() => {
    if (!requestedTab) return;
    setActiveTab(requestedTab.tab);
    setSearchQuery("");
  }, [requestedTab, setSearchQuery]);

  useEffect(() => {
    if (activeTab !== "remote") {
      setConfirmShutdown(false);
    }
  }, [activeTab]);

  const isSearchingAll = searchQuery.trim() !== "";
  const [showAdvanced, setShowAdvanced] = useState(false);
  const [secretsStatus, setSecretsStatus] = useState<string | null>(null);
  const [recommendedFeedback, setRecommendedFeedback] = useState<string | null>(null);
  const [rescanning, setRescanning] = useState(false);
  const [diagExporting, setDiagExporting] = useState(false);
  const [scheduleEnabledDraft, setScheduleEnabledDraft] = useState(false);
  const [altDlDraft, setAltDlDraft] = useState(512);
  const [altUlDraft, setAltUlDraft] = useState(128);
  const [localGridDraft, setLocalGridDraft] = useState<boolean[]>(() => buildEmptyGrid());
  const [savingSchedule, setSavingSchedule] = useState(false);
  const [scheduleError, setScheduleError] = useState<string | null>(null);
  const [confirmShutdown, setConfirmShutdown] = useState(false);
  const [shuttingDown, setShuttingDown] = useState(false);
  const [pickingFolder, setPickingFolder] = useState(false);
  const [removingRoot, setRemovingRoot] = useState<string | null>(null);
  const feedbackTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const tabRefs = useRef<Partial<Record<SettingsTabId, HTMLButtonElement | null>>>({});

  const sessionCtx = transport.getSessionContext();
  const isLocalDesktop = sessionCtx.isLocalIpc || sessionCtx.scope === "DesktopUi";
  const canPickLocalFolder = Boolean(transport.pickDirectory) && isLocalDesktop;
  const canRemoveLocalFolder = Boolean(transport.removeApprovedSaveRoot) && isLocalDesktop;

  const scheduleDragRef = useRef<{
    active: boolean;
    startSlot: number;
    targetValue: boolean;
    didDrag: boolean;
    suppressClick: boolean;
  }>({
    active: false,
    startSlot: -1,
    targetValue: true,
    didDrag: false,
    suppressClick: false,
  });

  useEffect(() => {
    if (!scheduleInfo) return;
    setScheduleEnabledDraft(scheduleInfo.enabled);
    setAltDlDraft(scheduleInfo.alt_limits.download_kib_s);
    setAltUlDraft(scheduleInfo.alt_limits.upload_kib_s);
    setLocalGridDraft(utcHourGridToLocal(scheduleInfo.hour_grid_utc));
  }, [scheduleInfo]);

  useEffect(() => {
    return () => {
      if (feedbackTimerRef.current) {
        clearTimeout(feedbackTimerRef.current);
      }
    };
  }, []);

  useEffect(() => {
    const endDrag = () => {
      if (scheduleDragRef.current.active) {
        scheduleDragRef.current.suppressClick = scheduleDragRef.current.didDrag;
        scheduleDragRef.current.active = false;
      }
    };
    window.addEventListener("pointerup", endDrag);
    window.addEventListener("pointercancel", endDrag);
    return () => {
      window.removeEventListener("pointerup", endDrag);
      window.removeEventListener("pointercancel", endDrag);
    };
  }, []);

  const visibleTabs = useMemo(
    () => TABS.filter((tab) => tab.id !== "updates" || capabilities.canManageUpdates),
    [capabilities.canManageUpdates],
  );

  const dirtyTabs = useMemo(() => {
    const set = new Set<SettingsTabId>();
    if (store.dirtyKeys.length === 0) return set;
    for (const desc of SETTING_CATALOG) {
      if (store.dirtyKeys.includes(desc.key)) {
        set.add(desc.tab);
      }
    }
    return set;
  }, [store.dirtyKeys]);

  const tabContextualDescriptors = useMemo(() => {
    if (activeTab === "all") {
      return SETTING_CATALOG;
    }
    return SETTING_CATALOG.filter(
      (item) => item.tab === activeTab && isContextuallyRelevant(item, store.draft),
    );
  }, [activeTab, store.draft]);

  const hiddenAdvancedCount = useMemo(() => {
    if (activeTab === "all") return 0;
    return tabContextualDescriptors.filter((item) => item.advanced).length;
  }, [activeTab, tabContextualDescriptors]);

  const visibleDescriptors = useMemo(() => {
    if (!isSearchingAll && activeTab !== "all") {
      if (showAdvanced) {
        return tabContextualDescriptors;
      }
      return tabContextualDescriptors.filter((item) => !item.advanced);
    }
    const q = searchQuery.trim().toLowerCase();
    if (!q) return SETTING_CATALOG;
    return SETTING_CATALOG.filter(
      (item) =>
        item.label.toLowerCase().includes(q) ||
        item.description.toLowerCase().includes(q) ||
        item.key.toLowerCase().includes(q) ||
        item.tab.toLowerCase().includes(q),
    );
  }, [activeTab, showAdvanced, tabContextualDescriptors, searchQuery, isSearchingAll]);

  const bestVpn = detectedInterfaces.find((iface) => iface.likely_vpn) ?? null;

  const showRecommendedLabel = (label: string) => {
    setRecommendedFeedback(label);
    if (feedbackTimerRef.current) {
      clearTimeout(feedbackTimerRef.current);
    }
    feedbackTimerRef.current = setTimeout(() => {
      setRecommendedFeedback(null);
    }, 1800);
  };

  const handleSelectTab = useCallback(
    (tabId: SettingsTabId) => {
      setActiveTab(tabId);
      if (searchQuery) {
        setSearchQuery("");
      }
    },
    [searchQuery, setSearchQuery],
  );

  const handleTabKeyDown = (e: React.KeyboardEvent<HTMLButtonElement>, currentIdx: number) => {
    let nextIdx: number | null = null;
    if (e.key === "ArrowDown" || e.key === "ArrowRight") {
      nextIdx = (currentIdx + 1) % visibleTabs.length;
    } else if (e.key === "ArrowUp" || e.key === "ArrowLeft") {
      nextIdx = (currentIdx - 1 + visibleTabs.length) % visibleTabs.length;
    } else if (e.key === "Home") {
      nextIdx = 0;
    } else if (e.key === "End") {
      nextIdx = visibleTabs.length - 1;
    }
    if (nextIdx === null) return;
    const nextTab = visibleTabs[nextIdx];
    if (!nextTab) return;
    e.preventDefault();
    handleSelectTab(nextTab.id);
    tabRefs.current[nextTab.id]?.focus();
  };

  const handleApplyRecommendedSetup = () => {
    if (!capabilities.canManageAdminSettings) return;
    if (bestVpn) {
      const alreadyMatching =
        store.draft.compartmentMode === "vpn_interface" &&
        store.draft.vpnInterfaceName === bestVpn.name &&
        store.draft.strictKillSwitch === true &&
        store.draft.suppressV6IfV4Only === true &&
        store.draft.dnsPolicy === "interface_dns_only";
      if (alreadyMatching) {
        showRecommendedLabel("Already set ✓");
        onNotify?.(`Already using recommended settings for ${bestVpn.name}`, "success");
        return;
      }
      onUpdateField("compartmentMode", "vpn_interface");
      onUpdateField("vpnInterfaceName", bestVpn.name);
      onUpdateField("strictKillSwitch", true);
      onUpdateField("suppressV6IfV4Only", true);
      onUpdateField("dnsPolicy", "interface_dns_only");
      showRecommendedLabel("Applied ✓");
      onNotify?.(
        `Recommended ${bestVpn.name} settings loaded. Click Apply Settings to save.`,
        "info",
      );
    } else {
      const alreadyMatching =
        store.draft.compartmentMode === "clearnet" &&
        store.draft.dnsPolicy === "interface_dns_only";
      if (alreadyMatching) {
        showRecommendedLabel("Already set ✓");
        onNotify?.("Already using recommended Clearnet defaults", "success");
        return;
      }
      onUpdateField("compartmentMode", "clearnet");
      onUpdateField("dnsPolicy", "interface_dns_only");
      showRecommendedLabel("Applied ✓");
      onNotify?.("Recommended Clearnet defaults loaded. Click Apply Settings to save.", "info");
    }
  };

  const handleRescanInterfaces = async () => {
    if (!onRefreshInterfaces || rescanning) return;
    setRescanning(true);
    try {
      await Promise.resolve(onRefreshInterfaces());
      onNotify?.("Network adapters refreshed", "info");
    } finally {
      setRescanning(false);
    }
  };

  const applySchedulePatch = async (patch: AutomationSchedulePatch) => {
    if (!onSaveSchedule || savingSchedule) return;
    setScheduleError(null);
    setSavingSchedule(true);
    try {
      await Promise.resolve(onSaveSchedule(patch));
    } catch (err) {
      const msg = err instanceof Error ? err.message : "Failed to update speed schedule";
      setScheduleError(msg);
      onNotify?.(msg, "warn");
    } finally {
      setSavingSchedule(false);
    }
  };

  const handleInspectVault = async () => {
    if (!capabilities.canManageAdminSettings) return;
    try {
      const resp = await transport.getAdminSecrets();
      const msg = `Vault status: ${resp.vault} (${resp.entries.length} sealed entries)`;
      setSecretsStatus(msg);
      onNotify?.(msg, "info");
    } catch (err) {
      const msg = err instanceof Error ? err.message : "Failed to inspect secrets vault";
      setSecretsStatus(msg);
      onNotify?.(msg, "warn");
    }
  };

  const handlePickFolderSetting = async (forApprovedRoots: boolean) => {
    if (!transport.pickDirectory || !capabilities.canManageAdminSettings || pickingFolder) return;
    setPickingFolder(true);
    try {
      const picked = await transport.pickDirectory();
      if (!picked) return;
      if (onApprovedRootAuthorized) {
        onApprovedRootAuthorized(picked);
      } else if (capabilities.canUseCustomSavePath) {
        if (!store.draft.approvedSaveRoots.includes(picked)) {
          onUpdateField("approvedSaveRoots", [...store.draft.approvedSaveRoots, picked]);
        }
        await Promise.resolve(onRefreshInterfaces?.());
      } else {
        await Promise.resolve(onRefreshInterfaces?.());
      }
      if (!forApprovedRoots) {
        onUpdateField("defaultSavePath", picked);
      }
      onNotify?.(
        forApprovedRoots
          ? `Approved download folder added: ${picked}`
          : `Approved ${picked}. Click Apply Settings to save it as your default download folder.`,
        "success",
      );
    } catch (err) {
      onNotify?.(err instanceof Error ? err.message : "Failed to choose folder", "warn");
    } finally {
      setPickingFolder(false);
    }
  };

  const handleRemoveApprovedRoot = async (root: string) => {
    if (!transport.removeApprovedSaveRoot || !capabilities.canManageAdminSettings || removingRoot) {
      return;
    }
    setRemovingRoot(root);
    try {
      const updated = await transport.removeApprovedSaveRoot(root);
      if (!updated) return;
      onApprovedRootsReplaced?.(updated);
      onNotify?.(`Removed approved download folder: ${root}`, "success");
    } catch (err) {
      onNotify?.(err instanceof Error ? err.message : "Failed to remove approved folder", "warn");
    } finally {
      setRemovingRoot(null);
    }
  };

  const renderField = (desc: SettingDescriptor) => {
    const locked = desc.adminOnly && !capabilities.canManageAdminSettings;
    const val = store.draft[desc.key];
    const isDirty = store.dirtyKeys.includes(desc.key);

    return (
      <div
        key={desc.key}
        data-testid={`setting-row-${desc.key}`}
        className={`setting-row ${isDirty ? "is-dirty" : ""} ${locked ? "is-locked" : ""}`}
      >
        <div className="setting-meta">
          <div className="setting-label-line">
            <label htmlFor={`setting-${desc.key}`} className="setting-label">
              {desc.label}
            </label>
            {desc.help && (
              <HelpTip
                topic={desc.label}
                summary={desc.help.summary}
                whyItProtects={desc.help.whyItProtects}
                recommended={desc.help.recommended}
                testId={`help-tip-${desc.key}`}
              />
            )}
            {desc.recommended && !locked && (
              <span className="setting-rec-tag">Recommended</span>
            )}
            {locked && <span className="badge badge-warn">Admin required</span>}
            {isDirty && <span className="badge badge-dirty">Modified</span>}
          </div>
          <p className="setting-desc">{desc.description}</p>
        </div>

        <div className="setting-control">
          {desc.kind === "boolean" && (
            <input
              id={`setting-${desc.key}`}
              type="checkbox"
              className="toggle-switch"
              disabled={locked}
              checked={Boolean(val)}
              onChange={(e) =>
                onUpdateField(desc.key, e.target.checked as AppSettings[typeof desc.key])
              }
            />
          )}

          {desc.kind === "number" && (
            <NumberSettingInput
              id={`setting-${desc.key}`}
              disabled={locked}
              value={typeof val === "number" ? val : 0}
              onCommit={(nextNum) =>
                onUpdateField(desc.key, nextNum as AppSettings[typeof desc.key])
              }
            />
          )}

          {desc.kind === "text" && desc.key === "defaultSavePath" && canPickLocalFolder ? (
            <div className="inline-add-row">
              {!capabilities.canUseCustomSavePath ? (
                <select
                  id={`setting-${desc.key}`}
                  disabled={locked || pickingFolder}
                  value={typeof val === "string" ? val : ""}
                  onChange={(e) =>
                    onUpdateField(desc.key, e.target.value as AppSettings[typeof desc.key])
                  }
                >
                  {(() => {
                    const current = typeof val === "string" ? val : "";
                    const options: string[] = [];
                    for (const root of store.draft.approvedSaveRoots) {
                      if (root && !options.includes(root)) {
                        options.push(root);
                      }
                    }
                    if (current && !options.includes(current)) {
                      options.push(current);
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
                  id={`setting-${desc.key}`}
                  type="text"
                  disabled={locked}
                  value={typeof val === "string" ? val : ""}
                  onChange={(e) =>
                    onUpdateField(desc.key, e.target.value as AppSettings[typeof desc.key])
                  }
                />
              )}
              <button
                type="button"
                className="btn-compact"
                data-testid="settings-pick-folder-btn"
                disabled={locked || pickingFolder || removingRoot !== null}
                onClick={() => void handlePickFolderSetting(false)}
              >
                {pickingFolder ? "Authorizing..." : "Choose Folder..."}
              </button>
            </div>
          ) : (
            desc.kind === "text" && (
              <input
                id={`setting-${desc.key}`}
                type="text"
                disabled={locked}
                value={typeof val === "string" ? val : ""}
                onChange={(e) =>
                  onUpdateField(desc.key, e.target.value as AppSettings[typeof desc.key])
                }
              />
            )
          )}

          {desc.kind === "select" && desc.options && (
            <select
              id={`setting-${desc.key}`}
              disabled={locked}
              value={String(val)}
              onChange={(e) =>
                onUpdateField(desc.key, e.target.value as AppSettings[typeof desc.key])
              }
            >
              {desc.options.map((opt) => (
                <option key={opt.value} value={opt.value}>
                  {opt.label}
                </option>
              ))}
            </select>
          )}

          {desc.kind === "string_list" &&
          desc.key === "approvedSaveRoots" &&
          !capabilities.canUseCustomSavePath &&
          canPickLocalFolder ? (
            <div className="settings-roots-editor">
              <ul className="settings-roots-chips">
                {(Array.isArray(val) ? val : []).map((root) => (
                  <li key={root} className="settings-root-pill">
                    <code dir="ltr">{root}</code>
                    {Array.isArray(val) && val.length > 1 && canRemoveLocalFolder && (
                      <button
                        type="button"
                        className="settings-chip-remove"
                        data-testid="settings-remove-approved-folder-btn"
                        aria-label={`Remove approved download folder ${root}`}
                        disabled={pickingFolder || removingRoot !== null}
                        onClick={() => void handleRemoveApprovedRoot(root)}
                      >
                        ×
                      </button>
                    )}
                  </li>
                ))}
              </ul>
              <div className="inline-add-row">
                <button
                  type="button"
                  className="btn-compact"
                  data-testid="settings-add-approved-folder-btn"
                  disabled={locked || pickingFolder || removingRoot !== null}
                  onClick={() => void handlePickFolderSetting(true)}
                >
                  {pickingFolder ? "Authorizing..." : "Add Folder..."}
                </button>
              </div>
              <p className="settings-roots-note">
                Folder additions and removals apply immediately after you confirm in the system dialog.
              </p>
            </div>
          ) : (
            desc.kind === "string_list" && (
              <input
                id={`setting-${desc.key}`}
                type="text"
                disabled={locked}
                value={Array.isArray(val) ? val.join(", ") : ""}
                onChange={(e) => {
                  const parts = e.target.value
                    .split(",")
                    .map((s) => s.trim())
                    .filter(Boolean);
                  onUpdateField(desc.key, parts as AppSettings[typeof desc.key]);
                }}
                placeholder="Comma-separated list"
              />
            )
          )}
        </div>
      </div>
    );
  };

  const builtinProtections = [
    "Zero Phone-Home",
    "Tunnel DNS",
    "Stealth (MSE/PE)",
    "Private-Torrent Lock",
    "File Guard",
  ];

  const activeTabMeta = TABS.find((t) => t.id === activeTab) ?? TABS[0]!;
  const activeTheme = uiPrefs?.theme ?? "obsidian";
  const activeAccent = uiPrefs?.accent ?? "gold";
  const activeDensity = uiPrefs?.density ?? "compact";
  const activeProgressDisplay = uiPrefs?.progressDisplay ?? "bar";
  const dirtyCount = store.dirtyKeys.length;

  return (
    <section className="settings-view" aria-label="Settings" data-testid="settings-view">
      <div className="settings-workspace-shell">
        <nav className="settings-card settings-nav-rail" aria-label="Settings navigation">
          <div className="settings-nav-eyebrow">Categories</div>
          <div
            className="settings-tabs"
            role="tablist"
            aria-orientation="vertical"
            aria-label="Settings categories"
          >
            {visibleTabs.map((tab, idx) => {
              const isSelected = activeTab === tab.id;
              const hasDirty = dirtyTabs.has(tab.id);
              return (
                <button
                  key={tab.id}
                  ref={(el) => {
                    tabRefs.current[tab.id] = el;
                  }}
                  type="button"
                  role="tab"
                  aria-selected={isSelected}
                  className={`tab-btn ${isSelected ? "is-active" : ""}`}
                  onClick={() => handleSelectTab(tab.id)}
                  onKeyDown={(e) => handleTabKeyDown(e, idx)}
                >
                  <span className="settings-nav-btn-main">
                    <SettingsTabIcon tabId={tab.id} />
                    <span>{tab.label}</span>
                  </span>
                  {hasDirty && <span className="settings-nav-dirty-dot" aria-hidden="true" />}
                </button>
              );
            })}
          </div>

          <div className="settings-nav-tools" aria-label="Security and diagnostic tools">
            <div className="settings-nav-eyebrow">Tools</div>
            <div className="settings-tool-stack is-rail-tools">
              <button
                type="button"
                className="settings-tool-btn is-compact"
                onClick={onOpenLeakSelfTest}
                data-testid="open-leak-test-btn"
              >
                <span className="btn-with-badge">
                  <span>Leak Self-Test</span>
                  {lastLeakReport && (
                    <span
                      className={`mini-badge ${
                        lastLeakReport.overall === "pass"
                          ? "badge-pass"
                          : lastLeakReport.overall === "warn"
                            ? "badge-warn"
                            : "badge-danger"
                      }`}
                    >
                      {lastLeakReport.overall.toUpperCase()}
                    </span>
                  )}
                </span>
                <span className="settings-tool-chevron" aria-hidden="true">
                  ›
                </span>
              </button>

              {capabilities.canManageTokensAndQr && (
                <button
                  type="button"
                  className="settings-tool-btn is-compact"
                  onClick={onOpenPhonePairing}
                  data-testid="open-phone-qr-btn"
                >
                  <span>Phone QR &amp; Tokens</span>
                  <span className="settings-tool-chevron" aria-hidden="true">
                    ›
                  </span>
                </button>
              )}

              {capabilities.canManageLifecycle && onOpenOrphanSweeper && (
                <button
                  type="button"
                  className="settings-tool-btn is-compact"
                  onClick={onOpenOrphanSweeper}
                  data-testid="settings-tool-orphan-sweeper-btn"
                >
                  <span>Orphan Sweeper</span>
                  <span className="settings-tool-chevron" aria-hidden="true">
                    ›
                  </span>
                </button>
              )}

              {capabilities.canManageAdminSettings && onOpenDebugLogs && (
                <button
                  type="button"
                  className="settings-tool-btn is-compact"
                  onClick={onOpenDebugLogs}
                  data-testid="open-debug-logs-btn"
                >
                  <span className="btn-with-badge">
                    <span>Debug Mode &amp; Logs</span>
                    <span className={`mini-badge ${debugModeEnabled ? "badge-pass" : ""}`}>
                      {debugModeEnabled ? "ON" : "OFF"}
                    </span>
                  </span>
                  <span className="settings-tool-chevron" aria-hidden="true">
                    ›
                  </span>
                </button>
              )}

              {capabilities.canManageAdminSettings && onExportDiagnostics && (
                <button
                  type="button"
                  className="settings-tool-btn is-compact"
                  disabled={diagExporting}
                  onClick={() => {
                    setDiagExporting(true);
                    void Promise.resolve(onExportDiagnostics()).finally(() =>
                      setDiagExporting(false),
                    );
                  }}
                  data-testid="export-diagnostics-btn"
                >
                  <span>{diagExporting ? "Exporting..." : "Export Diagnostics"}</span>
                  <span className="settings-tool-chevron" aria-hidden="true">
                    ›
                  </span>
                </button>
              )}
            </div>

            {sessionScope && (
              <div className="settings-nav-scope" data-testid="active-scope-badge">
                <span className="settings-nav-scope-label">Access</span>
                <span className="settings-nav-scope-val">{formatScopeLabel(sessionScope)}</span>
              </div>
            )}
          </div>
        </nav>

        <div className="settings-primary-col">
          <header className="settings-card settings-category-head">
            <div className="settings-category-copy">
              <h2 className="settings-category-title">
                {isSearchingAll ? "Search Results" : activeTabMeta.label}
              </h2>
              <p className="settings-category-sub">
                {isSearchingAll
                  ? `Filtering across all ${SETTING_CATALOG.length} configuration keys.`
                  : activeTabMeta.subtitle}
              </p>
            </div>

            {!isSearchingAll &&
              activeTab !== "all" &&
              activeTab !== "appearance" &&
              activeTab !== "updates" && (
                <div className="settings-tabs-right">
                  <span className="settings-mode-label">
                    {showAdvanced ? "Showing all options" : "Standard options"}
                  </span>
                  {(hiddenAdvancedCount > 0 || showAdvanced) && (
                    <button
                      type="button"
                      className="btn-xs"
                      onClick={() => setShowAdvanced((prev) => !prev)}
                      data-testid="toggle-advanced-settings-btn"
                    >
                      {showAdvanced ? "Hide advanced" : `Advanced (${hiddenAdvancedCount})`}
                    </button>
                  )}
                </div>
              )}
          </header>

          {!capabilities.canManageAdminSettings && (
            <div role="status" className="warn-banner" data-testid="settings-rbac-lock-notice">
              You&apos;re signed in with restricted access. Network, folder, pairing, and automation
              settings require Admin access.
            </div>
          )}

          {activeTab === "all" && externalSearchQuery === undefined && (
            <div className="settings-card settings-inline-search-card">
              <div className="all-settings-search-bar">
                <input
                  type="search"
                  aria-label="Search All Settings"
                  placeholder="Search all settings by key, label, or description..."
                  value={searchQuery}
                  onChange={(e) => setSearchQuery(e.target.value)}
                  className="input-search"
                />
              </div>
            </div>
          )}

          {isSearchingAll && (
            <div className="settings-search-banner">
              <span>
                Showing <strong>{visibleDescriptors.length}</strong> matching setting
                {visibleDescriptors.length === 1 ? "" : "s"}
              </span>
              <button
                type="button"
                className="btn-xs btn-ghost"
                onClick={() => setSearchQuery("")}
              >
                Clear search
              </button>
            </div>
          )}

          {activeTab === "updates" && !isSearchingAll ? (
            capabilities.canManageUpdates ? (
              <div className="settings-section-frame">
                <UpdatesSettingsSection
                  transport={transport}
                  capabilities={capabilities}
                  canApplyInPlaceUpdate={canApplyInPlaceUpdate}
                  onSnapshotChange={onUpdateSnapshotChange}
                  onNotify={onNotify}
                />
              </div>
            ) : null
          ) : activeTab === "appearance" && !isSearchingAll ? (
            <div className="appearance-sections" data-testid="settings-appearance-panel">
              <AppearanceLivePreview
                theme={activeTheme}
                accent={activeAccent}
                density={activeDensity}
                progressDisplay={activeProgressDisplay}
              />

              <div className="settings-card appearance-card">
                <div className="appearance-block-head">
                  <span className="setting-label">Workspace Theme</span>
                  <p className="setting-desc">
                    Choose the base surface palette and contrast across Diskrete. Saved locally.
                  </p>
                </div>
                <div
                  className="scenario-tile-grid scenario-tile-grid-4"
                  role="group"
                  aria-label="Workspace theme"
                >
                  {WORKSPACE_THEMES.map((themeItem) => {
                    const isActive = activeTheme === themeItem.id;
                    return (
                      <button
                        key={themeItem.id}
                        type="button"
                        className={`scenario-tile theme-tile ${isActive ? "is-active" : ""}`}
                        aria-label={`Workspace theme: ${themeItem.label}`}
                        data-testid={`theme-option-${themeItem.id}`}
                        aria-pressed={isActive}
                        onClick={() => onUpdateTheme?.(themeItem.id)}
                      >
                        <span
                          className="theme-preview-chip"
                          style={{
                            backgroundColor: themeItem.canvasHex,
                            borderColor:
                              themeItem.polarity === "light"
                                ? "rgba(15, 23, 42, 0.16)"
                                : "rgba(255, 255, 255, 0.14)",
                          }}
                          aria-hidden="true"
                        >
                          <span
                            className="theme-preview-sidebar"
                            style={{ backgroundColor: themeItem.sidebarHex }}
                          >
                            <span
                              className="theme-preview-cta"
                              style={{ backgroundColor: themeItem.accentHex }}
                            />
                            <span className="theme-preview-line" />
                          </span>
                          <span className="theme-preview-main">
                            <span
                              className="theme-preview-card"
                              style={{ backgroundColor: themeItem.surfaceHex }}
                            >
                              <span
                                className="theme-preview-bar"
                                style={{ backgroundColor: themeItem.accentHex }}
                              />
                            </span>
                          </span>
                        </span>
                        <span className="scenario-tile-copy">
                          <span className="scenario-tile-title">{themeItem.label}</span>
                          <span className="scenario-tile-sub">{themeItem.subtitle}</span>
                        </span>
                      </button>
                    );
                  })}
                </div>
              </div>

              <div className="settings-card appearance-card">
                <div className="appearance-block-head">
                  <span className="setting-label">Accent Color</span>
                  <p className="setting-desc">
                    Highlight color paired with your selected workspace theme. Saved locally.
                  </p>
                </div>
                <div className="scenario-tile-grid scenario-tile-grid-5">
                  {ACCENT_PALETTES.map((pal) => {
                    const isActive = activeAccent === pal.id;
                    return (
                      <button
                        key={pal.id}
                        type="button"
                        className={`scenario-tile ${isActive ? "is-active" : ""}`}
                        style={
                          isActive
                            ? ({
                                borderColor: pal.hex,
                              } as React.CSSProperties)
                            : undefined
                        }
                        aria-label={`Accent color: ${pal.label}`}
                        data-testid={`accent-swatch-${pal.id}`}
                        aria-pressed={isActive}
                        onClick={() => onUpdateAccent?.(pal.id)}
                      >
                        <span
                          className="scenario-tile-icon-ring"
                          style={{
                            borderColor: isActive ? pal.hex : "var(--border-strong)",
                            backgroundColor: `${pal.hex}22`,
                          }}
                          aria-hidden="true"
                        >
                          <span className="swatch-dot-lg" style={{ backgroundColor: pal.hex }} />
                        </span>
                        <span className="scenario-tile-title">{pal.label}</span>
                        {pal.id === "gold" && (
                          <span className="accent-flagship-tag" aria-hidden="true">
                            Flagship
                          </span>
                        )}
                      </button>
                    );
                  })}
                </div>
              </div>

              <div className="settings-card appearance-card">
                <div className="appearance-block-head">
                  <span className="setting-label">Workspace Density</span>
                  <p className="setting-desc">
                    Choose between spacious download cards or a compact multi-column table. Saved locally.
                  </p>
                </div>
                <div
                  className="scenario-tile-grid scenario-tile-grid-2"
                  role="group"
                  aria-label="Workspace density"
                >
                  <button
                    type="button"
                    className={`scenario-tile scenario-tile-wide ${activeDensity === "compact" ? "is-active" : ""}`}
                    data-testid="density-toggle-compact"
                    aria-pressed={activeDensity === "compact"}
                    onClick={() => onUpdateDensity?.("compact")}
                  >
                    <span className="scenario-tile-icon-box" aria-hidden="true">
                      <svg viewBox="0 0 24 24" width="22" height="22" fill="none">
                        <path
                          d="M4 6.5h16M4 10.5h16M4 14.5h16M4 18.5h16"
                          stroke="currentColor"
                          strokeWidth="1.8"
                          strokeLinecap="round"
                        />
                      </svg>
                    </span>
                    <span className="scenario-tile-copy">
                      <span className="scenario-tile-title">Compact</span>
                      <span className="scenario-tile-sub">Multi-column table with resizable columns</span>
                    </span>
                  </button>

                  <button
                    type="button"
                    className={`scenario-tile scenario-tile-wide ${activeDensity === "comfortable" ? "is-active" : ""}`}
                    data-testid="density-toggle-comfortable"
                    aria-pressed={activeDensity === "comfortable"}
                    onClick={() => onUpdateDensity?.("comfortable")}
                  >
                    <span className="scenario-tile-icon-box" aria-hidden="true">
                      <svg viewBox="0 0 24 24" width="22" height="22" fill="none">
                        <rect
                          x="3.5"
                          y="4.5"
                          width="17"
                          height="6"
                          rx="1.8"
                          stroke="currentColor"
                          strokeWidth="1.7"
                        />
                        <rect
                          x="3.5"
                          y="13.5"
                          width="17"
                          height="6"
                          rx="1.8"
                          stroke="currentColor"
                          strokeWidth="1.7"
                        />
                      </svg>
                    </span>
                    <span className="scenario-tile-copy">
                      <span className="scenario-tile-title">Comfortable</span>
                      <span className="scenario-tile-sub">Expanded stacked cards</span>
                    </span>
                  </button>
                </div>
              </div>

              <div className="settings-card appearance-card">
                <div className="appearance-block-head">
                  <span className="setting-label">Progress Display</span>
                  <p className="setting-desc">
                    Choose how download progress is shown in the torrent list. Saved locally.
                  </p>
                </div>
                <div
                  className="scenario-tile-grid scenario-tile-grid-2"
                  role="group"
                  aria-label="Progress display"
                >
                  <button
                    type="button"
                    className={`scenario-tile scenario-tile-wide ${activeProgressDisplay === "bar" ? "is-active" : ""}`}
                    data-testid="progress-display-bar"
                    aria-pressed={activeProgressDisplay === "bar"}
                    onClick={() => onUpdateProgressDisplay?.("bar")}
                  >
                    <span className="scenario-tile-icon-box" aria-hidden="true">
                      <svg viewBox="0 0 24 24" width="22" height="22" fill="none">
                        <rect
                          x="3.5"
                          y="10"
                          width="17"
                          height="4"
                          rx="2"
                          stroke="currentColor"
                          strokeWidth="1.6"
                        />
                        <rect x="4" y="10.5" width="10.5" height="3" rx="1.5" fill="currentColor" />
                      </svg>
                    </span>
                    <span className="scenario-tile-copy">
                      <span className="scenario-tile-title">Progress Bar</span>
                      <span className="scenario-tile-sub">Percentage with a visual progress bar</span>
                    </span>
                  </button>

                  <button
                    type="button"
                    className={`scenario-tile scenario-tile-wide ${activeProgressDisplay === "ratio" ? "is-active" : ""}`}
                    data-testid="progress-display-ratio"
                    aria-pressed={activeProgressDisplay === "ratio"}
                    onClick={() => onUpdateProgressDisplay?.("ratio")}
                  >
                    <span className="scenario-tile-icon-box" aria-hidden="true">
                      <svg viewBox="0 0 24 24" width="22" height="22" fill="none">
                        <path
                          d="M5 17L19 7M6.5 7.5h3.5M14 16.5h3.5"
                          stroke="currentColor"
                          strokeWidth="1.8"
                          strokeLinecap="round"
                        />
                      </svg>
                    </span>
                    <span className="scenario-tile-copy">
                      <span className="scenario-tile-title">Downloaded / Total</span>
                      <span className="scenario-tile-sub">Size ratio (e.g. 2.9 GB / 4.5 GB)</span>
                    </span>
                  </button>
                </div>
              </div>

              <div
                className="settings-card appearance-card"
                data-testid="settings-behavior-panel"
              >
                <div className="appearance-block-head">
                  <span className="setting-label">Desktop Behavior &amp; Notifications</span>
                  <p className="setting-desc">
                    Control tray close behavior and local completion notices. Saved locally.
                  </p>
                </div>
                <div className="settings-list">
                  <div className="setting-row">
                    <div className="setting-meta">
                      <label htmlFor="pref-close-to-tray" className="setting-label">
                        Minimize to tray when closing window
                      </label>
                      <p className="setting-desc">
                        Keep downloads running in the background tray instead of quitting when clicking Close.
                      </p>
                    </div>
                    <div className="setting-control">
                      <input
                        id="pref-close-to-tray"
                        type="checkbox"
                        className="toggle-switch"
                        data-testid="pref-close-to-tray"
                        checked={Boolean(uiPrefs?.closeToTray)}
                        onChange={(e) => onUpdateCloseToTray?.(e.target.checked)}
                      />
                    </div>
                  </div>

                  <div className="setting-row">
                    <div className="setting-meta">
                      <label htmlFor="pref-notify-on-complete" className="setting-label">
                        Notify when downloads finish
                      </label>
                      <p className="setting-desc">
                        Shows a local desktop/browser notice on completion (zero remote push or network calls).
                      </p>
                    </div>
                    <div className="setting-control">
                      <input
                        id="pref-notify-on-complete"
                        type="checkbox"
                        className="toggle-switch"
                        data-testid="pref-notify-on-complete"
                        checked={uiPrefs?.notifyOnComplete !== false}
                        onChange={(e) => onUpdateNotifyOnComplete?.(e.target.checked)}
                      />
                    </div>
                  </div>

                  <div className="setting-row">
                    <div className="setting-meta">
                      <label htmlFor="pref-mask-notification-titles" className="setting-label">
                        Hide torrent names in notifications
                      </label>
                      <p className="setting-desc">
                        Recommended: masks download titles on lock screens and OS notification history.
                      </p>
                    </div>
                    <div className="setting-control">
                      <input
                        id="pref-mask-notification-titles"
                        type="checkbox"
                        className="toggle-switch"
                        data-testid="pref-mask-notification-titles"
                        checked={uiPrefs?.maskNotificationTitles !== false}
                        onChange={(e) => onUpdateMaskNotifications?.(e.target.checked)}
                      />
                    </div>
                  </div>
                </div>
              </div>
            </div>
          ) : (
            <>
              {activeTab === "privacy" && !isSearchingAll && (
                <div
                  className="settings-card settings-vpn-banner auto-detect-card"
                  data-testid="settings-auto-detect-card"
                >
                  <div className="vpn-banner-left">
                    <span className={`diag-route-status ${bestVpn ? "is-ready" : ""}`}>
                      <span className="diag-route-dot" aria-hidden="true" />
                      <span>{bestVpn ? "VPN Ready" : "No VPN detected"}</span>
                    </span>
                    <span className="vpn-banner-detail">
                      {bestVpn
                        ? bestVpn.name
                        : detectedInterfaces.length > 0
                          ? `Adapters: ${detectedInterfaces.map((i) => i.name).join(", ")}`
                          : "Connect your VPN and click Re-scan"}
                    </span>
                  </div>
                  <div className="vpn-banner-actions">
                    {onRefreshInterfaces && (
                      <button
                        type="button"
                        className="btn-xs"
                        disabled={rescanning}
                        onClick={() => void handleRescanInterfaces()}
                      >
                        {rescanning ? "Scanning..." : "Re-scan"}
                      </button>
                    )}
                    {capabilities.canManageAdminSettings && (
                      <button
                        type="button"
                        className="btn-xs btn-primary"
                        data-testid="use-recommended-btn"
                        onClick={handleApplyRecommendedSetup}
                      >
                        {recommendedFeedback ?? (bestVpn ? `Use ${bestVpn.name}` : "Use Clearnet")}
                      </button>
                    )}
                  </div>
                </div>
              )}

              <div className="settings-list settings-card">
                {visibleDescriptors.length === 0 ? (
                  <p className="muted-text settings-empty-msg">
                    No settings match &ldquo;{searchQuery}&rdquo;.
                  </p>
                ) : (
                  visibleDescriptors.map(renderField)
                )}
              </div>

              {activeTab === "privacy" && !isSearchingAll && (
                <details
                  className="settings-card settings-shields-disclosure protection-defaults-bar"
                  data-testid="protection-defaults-bar"
                >
                  <summary className="settings-shields-summary">
                    <span className="settings-shields-title">
                      <span className="prot-status-on" aria-hidden="true">
                        <svg width="13" height="13" viewBox="0 0 12 12" fill="none">
                          <path
                            d="M2.5 6.2L4.85 8.55L9.5 3.65"
                            stroke="currentColor"
                            strokeWidth="1.6"
                            strokeLinecap="round"
                            strokeLinejoin="round"
                          />
                        </svg>
                      </span>
                      <span>{builtinProtections.length} built-in privacy shields active</span>
                    </span>
                    <span className="settings-shields-hint">View details ▾</span>
                  </summary>
                  <div className="prot-checklist settings-shields-list">
                    {builtinProtections.map((item) => (
                      <div key={item} className="prot-checklist-row">
                        <span>{item}</span>
                        <span className="prot-status-on">
                          <svg width="12" height="12" viewBox="0 0 12 12" fill="none" aria-hidden="true">
                            <path
                              d="M2.5 6.2L4.85 8.55L9.5 3.65"
                              stroke="currentColor"
                              strokeWidth="1.5"
                              strokeLinecap="round"
                              strokeLinejoin="round"
                            />
                          </svg>
                          <span>On</span>
                        </span>
                      </div>
                    ))}
                  </div>
                </details>
              )}
            </>
          )}

          {activeTab === "speed" && !isSearchingAll && capabilities.canManageAdminSettings && (
            <div className="schedule-card settings-card" data-testid="bandwidth-schedule-panel">
              <div className="schedule-card-head">
                <div>
                  <h3>Speed Presets &amp; Weekly Alt-Speed Schedule</h3>
                  <p className="setting-desc">
                    Apply one-click bandwidth presets or schedule quieter speeds across local hours.
                    {scheduleInfo?.alt_active_now ? " Alt-Speed is currently active." : ""}
                  </p>
                </div>
                <div className="schedule-preset-pills">
                  <button
                    type="button"
                    className="btn-xs"
                    data-testid="speed-preset-unlimited"
                    disabled={savingSchedule || !onSaveSchedule}
                    onClick={() =>
                      void applySchedulePatch({
                        manual_override: false,
                        normal_limits: { download_kib_s: 0, upload_kib_s: 0 },
                      })
                    }
                  >
                    Unlimited
                  </button>
                  <button
                    type="button"
                    className="btn-xs"
                    data-testid="speed-preset-balanced"
                    disabled={savingSchedule || !onSaveSchedule}
                    onClick={() =>
                      void applySchedulePatch({
                        manual_override: false,
                        normal_limits: { download_kib_s: 5120, upload_kib_s: 1024 },
                      })
                    }
                  >
                    Balanced (5 / 1 MiB/s)
                  </button>
                  <button
                    type="button"
                    className={`btn-xs ${scheduleInfo?.alt_active_now ? "is-active-preset" : ""}`}
                    data-testid="speed-preset-alt"
                    disabled={savingSchedule || !onSaveSchedule}
                    onClick={() => void applySchedulePatch({ manual_override: true })}
                  >
                    Quiet (Alt-Speed)
                  </button>
                  <button
                    type="button"
                    className="btn-xs"
                    data-testid="speed-preset-follow"
                    disabled={savingSchedule || !onSaveSchedule}
                    onClick={() => void applySchedulePatch({ clear_manual_override: true })}
                  >
                    Follow Schedule
                  </button>
                </div>
              </div>

              {scheduleError && (
                <div role="alert" className="error-banner" data-testid="schedule-error-banner">
                  {scheduleError}
                </div>
              )}

              <div className="schedule-controls-row">
                <label className="inline-check">
                  <input
                    type="checkbox"
                    checked={scheduleEnabledDraft}
                    data-testid="schedule-enabled-checkbox"
                    onChange={(e) => setScheduleEnabledDraft(e.target.checked)}
                  />
                  <span>Enable weekly Alt-Speed schedule</span>
                </label>

                <div className="schedule-limit-inputs">
                  <label htmlFor="alt-dl-kib" className="muted-text">
                    Alt Down (KB/s)
                  </label>
                  <NumberSettingInput
                    id="alt-dl-kib"
                    value={altDlDraft}
                    disabled={savingSchedule}
                    onCommit={(v) => setAltDlDraft(Math.max(0, Math.round(v)))}
                  />
                  <label htmlFor="alt-ul-kib" className="muted-text">
                    Alt Up (KB/s)
                  </label>
                  <NumberSettingInput
                    id="alt-ul-kib"
                    value={altUlDraft}
                    disabled={savingSchedule}
                    onCommit={(v) => setAltUlDraft(Math.max(0, Math.round(v)))}
                  />
                </div>
              </div>

              <div className="schedule-window-bar">
                <span className="muted-text">Quick windows (local time):</span>
                <button
                  type="button"
                  className="btn-xs"
                  onClick={() => setLocalGridDraft(buildNightlyGrid())}
                >
                  Nightly (00:00-07:00)
                </button>
                <button
                  type="button"
                  className="btn-xs"
                  onClick={() => setLocalGridDraft(buildWorkdayGrid())}
                >
                  Workdays (09:00-17:00)
                </button>
                <button
                  type="button"
                  className="btn-xs btn-ghost"
                  onClick={() => setLocalGridDraft(buildEmptyGrid())}
                >
                  Clear grid
                </button>
              </div>

              <div className="schedule-grid-shell">
                <div className="schedule-grid" role="group" aria-label="Weekly Alt-Speed hours">
                  <div className="schedule-grid-corner" aria-hidden="true" />
                  {HOURS_24.map((hr) => (
                    <div key={hr} className="schedule-hour-hdr" aria-hidden="true">
                      {String(hr).padStart(2, "0")}
                    </div>
                  ))}
                  {WEEKDAY_LABELS.map((dayLabel, dayIdx) => (
                    <React.Fragment key={dayLabel}>
                      <div className="schedule-day-label">{dayLabel}</div>
                      {HOURS_24.map((hourIdx) => {
                        const slot = dayIdx * 24 + hourIdx;
                        const active = Boolean(localGridDraft[slot]);
                        return (
                          <button
                            key={slot}
                            type="button"
                            className={`schedule-cell ${active ? "is-alt" : ""}`}
                            aria-label={`${dayLabel} ${String(hourIdx).padStart(2, "0")}:00 Alt-Speed`}
                            aria-pressed={active}
                            data-testid={`schedule-cell-${dayIdx}-${hourIdx}`}
                            onPointerDown={(e) => {
                              if (e.button !== 0) return;
                              scheduleDragRef.current = {
                                active: true,
                                startSlot: slot,
                                targetValue: !active,
                                didDrag: false,
                                suppressClick: false,
                              };
                            }}
                            onPointerEnter={() => {
                              const drag = scheduleDragRef.current;
                              if (!drag.active) return;
                              if (!drag.didDrag && slot === drag.startSlot) return;
                              drag.didDrag = true;
                              setLocalGridDraft((prev) =>
                                prev.map((v, idx) =>
                                  idx === slot || idx === drag.startSlot ? drag.targetValue : v,
                                ),
                              );
                            }}
                            onClick={() => {
                              if (scheduleDragRef.current.suppressClick) {
                                scheduleDragRef.current.suppressClick = false;
                                return;
                              }
                              setLocalGridDraft((prev) =>
                                prev.map((v, idx) => (idx === slot ? !v : v)),
                              );
                            }}
                          />
                        );
                      })}
                    </React.Fragment>
                  ))}
                </div>
              </div>

              <div className="schedule-card-footer">
                <span className="muted-text schedule-hours-count">
                  {localGridDraft.filter(Boolean).length} scheduled hours/week (converted to UTC when saved)
                </span>
                <button
                  type="button"
                  className="btn-compact btn-primary"
                  data-testid="save-schedule-btn"
                  disabled={savingSchedule || !onSaveSchedule}
                  onClick={() =>
                    void applySchedulePatch({
                      enabled: scheduleEnabledDraft,
                      alt_limits: {
                        download_kib_s: altDlDraft,
                        upload_kib_s: altUlDraft,
                      },
                      hour_grid_utc: localHourGridToUtc(localGridDraft),
                    })
                  }
                >
                  {savingSchedule ? "Saving..." : "Save Schedule"}
                </button>
              </div>
            </div>
          )}

          {activeTab === "downloads" && !isSearchingAll && (
            <div
              className="settings-card settings-migration-card"
              data-testid="settings-migration-card"
            >
              <div className="appearance-block-head">
                <span className="setting-label">Migrate from qBittorrent or Transmission</span>
                <p className="setting-desc">
                  Import torrents, fastresume progress, categories, tags, and path mappings without
                  re-hashing local data. Pieces are verified lazily before their first upload.
                </p>
              </div>
              {capabilities.canAddTorrent &&
              capabilities.canManageAdminSettings &&
              transport.pickImportSource &&
              transport.previewMigration &&
              transport.executeMigration &&
              onOpenMigration ? (
                <div className="settings-quick-actions">
                  <button
                    type="button"
                    className="btn-compact btn-primary"
                    onClick={onOpenMigration}
                    data-testid="open-migration-wizard-btn"
                  >
                    Launch Migration Wizard
                  </button>
                </div>
              ) : (
                <p className="muted-text" data-testid="migration-cli-hint">
                  Use the Desktop app wizard locally, or run{" "}
                  <code>diskrete-ctl import &lt;folder&gt; --dry-run</code> on the daemon host.
                </p>
              )}
            </div>
          )}

          {activeTab === "automation" && !isSearchingAll && (
            <div className="settings-section-frame">
              <LifecycleSettingsSection
                transport={transport}
                capabilities={capabilities}
                onOpenOrphanSweeper={onOpenOrphanSweeper}
                onNotify={onNotify}
              />
            </div>
          )}

          {activeTab === "remote" && !isSearchingAll && capabilities.canManageAdminSettings && (
            <div
              className="admin-danger-zone settings-card"
              data-testid="admin-controls-panel"
            >
              <h3>Background Service</h3>
              <div className="admin-btn-row">
                <button type="button" className="btn-compact" onClick={() => void handleInspectVault()}>
                  Check Credentials Vault
                </button>
                {!confirmShutdown ? (
                  <button
                    type="button"
                    className="btn-compact btn-danger"
                    data-testid="shutdown-daemon-btn"
                    onClick={() => setConfirmShutdown(true)}
                  >
                    Stop Background Service
                  </button>
                ) : (
                  <div className="admin-confirm-row" role="alert" data-testid="shutdown-confirm-box">
                    <span className="muted-text">
                      Stop the background service? Active transfers will pause until restarted.
                    </span>
                    <button
                      type="button"
                      className="btn-compact btn-danger"
                      disabled={shuttingDown}
                      data-testid="confirm-shutdown-daemon-btn"
                      onClick={async () => {
                        setShuttingDown(true);
                        try {
                          await Promise.resolve(onShutdownDaemon());
                        } catch (err) {
                          const msg =
                            err instanceof Error ? err.message : "Failed to stop background service";
                          setSecretsStatus(msg);
                          onNotify?.(msg, "warn");
                        } finally {
                          setShuttingDown(false);
                          setConfirmShutdown(false);
                        }
                      }}
                    >
                      {shuttingDown ? "Stopping..." : "Confirm Stop Service"}
                    </button>
                    <button
                      type="button"
                      className="btn-compact"
                      disabled={shuttingDown}
                      data-testid="cancel-shutdown-daemon-btn"
                      onClick={() => setConfirmShutdown(false)}
                    >
                      Cancel
                    </button>
                  </div>
                )}
              </div>
              {secretsStatus && <p className="muted-text">{secretsStatus}</p>}
            </div>
          )}

          {((activeTab !== "appearance" && activeTab !== "updates") || isSearchingAll) && (
            <div className="settings-footer-wrap">
              {errorMessages.length > 0 && (
                <div role="alert" className="error-banner" data-testid="settings-error-banner">
                  {errorMessages.map((msg, i) => (
                    <div key={i}>{msg}</div>
                  ))}
                </div>
              )}

              {statusMessage && (
                <div role="status" className="success-banner" data-testid="settings-status-banner">
                  {statusMessage}
                </div>
              )}

              <div className={`settings-footer-bar ${dirtyCount > 0 ? "is-dirty" : ""}`}>
                <span className="settings-dirty-label" data-testid="settings-dirty-count">
                  {dirtyCount === 0
                    ? "No unsaved changes · Local until applied"
                    : `${dirtyCount} unsaved change${dirtyCount === 1 ? "" : "s"} · Local until applied`}
                </span>
                <div className="footer-right-actions">
                  <button
                    type="button"
                    className="btn-compact settings-discard-btn"
                    disabled={dirtyCount === 0 || applying}
                    onClick={onCancel}
                    data-testid="settings-cancel-btn"
                  >
                    Discard Changes
                  </button>
                  <button
                    type="button"
                    className="btn-primary settings-apply-btn"
                    disabled={applying || !capabilities.canManageAdminSettings || dirtyCount === 0}
                    onClick={() => void onApply()}
                    data-testid="settings-apply-btn"
                  >
                    {applying ? "Applying..." : "Apply Settings"}
                  </button>
                </div>
              </div>
            </div>
          )}
        </div>
      </div>
    </section>
  );
};
