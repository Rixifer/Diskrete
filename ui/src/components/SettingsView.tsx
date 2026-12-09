import React, { useEffect, useMemo, useRef, useState } from "react";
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
import { HelpTip } from "./HelpTip";
import { LifecycleSettingsSection } from "./LifecycleSettingsSection";
import { UpdatesSettingsSection } from "./UpdatesSettingsSection";

export interface SettingsViewProps {
  store: TransactionalSettingsStore;
  transport: ControlTransport;
  capabilities: RbacCapabilities;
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
  onUpdateField: <K extends keyof AppSettings>(key: K, value: AppSettings[K]) => void;
  onCancel: () => void;
  onApply: () => Promise<void>;
  onOpenPhonePairing: () => void;
  onOpenLeakSelfTest: () => void;
  onOpenMigration?: () => void;
  onOpenOrphanSweeper?: () => void;
  onShutdownDaemon: () => Promise<void>;
  onNotify?: (message: string, tone?: "info" | "success" | "warn") => void;
  applying: boolean;
  statusMessage: string | null;
  errorMessages: string[];
  externalSearchQuery?: string;
  onExternalSearchChange?: (query: string) => void;
}

const TABS: Array<{ id: SettingsTabId; label: string }> = [
  { id: "privacy", label: "Privacy & Network" },
  { id: "downloads", label: "Downloads & Save Roots" },
  { id: "speed", label: "Speed & Queue" },
  { id: "remote", label: "Remote Access & Pairing" },
  { id: "automation", label: "Automation" },
  { id: "appearance", label: "Appearance" },
  { id: "updates", label: "Updates" },
  { id: "all", label: "All Settings" },
];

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

export const SettingsView: React.FC<SettingsViewProps> = ({
  store,
  transport,
  capabilities,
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
  onUpdateField,
  onCancel,
  onApply,
  onOpenPhonePairing,
  onOpenLeakSelfTest,
  onOpenMigration,
  onOpenOrphanSweeper,
  onShutdownDaemon,
  onNotify,
  applying,
  statusMessage,
  errorMessages,
  externalSearchQuery,
  onExternalSearchChange,
}) => {
  const [activeTab, setActiveTab] = useState<SettingsTabId>("privacy");
  const [localSearchQuery, setLocalSearchQuery] = useState("");
  const searchQuery = externalSearchQuery ?? localSearchQuery;
  const setSearchQuery = onExternalSearchChange ?? setLocalSearchQuery;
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
  const feedbackTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);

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
        `Recommended ${bestVpn.name} settings loaded — click Apply to save`,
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
      onNotify?.("Recommended Clearnet defaults loaded — click Apply to save", "info");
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
    if (!transport.pickDirectory || !capabilities.canManageAdminSettings) return;
    try {
      const picked = await transport.pickDirectory();
      if (!picked) return;
      if (!forApprovedRoots) {
        onUpdateField("defaultSavePath", picked);
      }
      if (!store.draft.approvedSaveRoots.includes(picked)) {
        onUpdateField("approvedSaveRoots", [...store.draft.approvedSaveRoots, picked]);
      }
      await Promise.resolve(onRefreshInterfaces?.());
      onNotify?.(
        forApprovedRoots
          ? `Authorized download folder: ${picked}`
          : `Selected download folder: ${picked} — click Apply to save default path`,
        "success",
      );
    } catch (err) {
      onNotify?.(err instanceof Error ? err.message : "Failed to choose folder", "warn");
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

          {desc.kind === "text" && desc.key === "defaultSavePath" && transport.pickDirectory ? (
            <div className="inline-add-row">
              <input
                id={`setting-${desc.key}`}
                type="text"
                disabled={locked}
                value={typeof val === "string" ? val : ""}
                onChange={(e) =>
                  onUpdateField(desc.key, e.target.value as AppSettings[typeof desc.key])
                }
              />
              <button
                type="button"
                className="btn-compact"
                data-testid="settings-pick-folder-btn"
                disabled={locked}
                onClick={() => void handlePickFolderSetting(false)}
              >
                Choose Folder...
              </button>
            </div>
          ) : desc.kind === "text" && (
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
          transport.pickDirectory ? (
            <div className="inline-add-row">
              <input
                id={`setting-${desc.key}`}
                type="text"
                readOnly
                value={Array.isArray(val) ? val.join(", ") : ""}
              />
              <button
                type="button"
                className="btn-compact"
                data-testid="settings-add-approved-folder-btn"
                disabled={locked}
                onClick={() => void handlePickFolderSetting(true)}
              >
                Add Folder...
              </button>
            </div>
          ) : desc.kind === "string_list" && (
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

  return (
    <section className="settings-view" aria-label="Settings" data-testid="settings-view">
      <div className="settings-tabs-bar">
        <div className="settings-tabs" role="tablist" aria-label="Settings categories">
          {TABS.filter((tab) => tab.id !== "updates" || capabilities.canManageUpdates).map((tab) => (
            <button
              key={tab.id}
              type="button"
              role="tab"
              aria-selected={activeTab === tab.id}
              className={`tab-btn ${activeTab === tab.id ? "is-active" : ""}`}
              onClick={() => {
                setActiveTab(tab.id);
                if (searchQuery) {
                  setSearchQuery("");
                }
              }}
            >
              {tab.label}
            </button>
          ))}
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
      </div>

      <div className="settings-workspace-grid">
        <div className="settings-primary-col">
          {!capabilities.canManageAdminSettings && (
            <div role="status" className="warn-banner" data-testid="settings-rbac-lock-notice">
              You&apos;re signed in with restricted access. Network, folder, pairing, and automation
              settings require Admin access.
            </div>
          )}

          {activeTab === "all" && externalSearchQuery === undefined && (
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
              <UpdatesSettingsSection
                transport={transport}
                capabilities={capabilities}
                onNotify={onNotify}
              />
            ) : null
          ) : activeTab === "appearance" && !isSearchingAll ? (
            <div className="appearance-sections" data-testid="settings-appearance-panel">
              <div className="appearance-block">
                <div className="appearance-block-head">
                  <span className="setting-label">Workspace Theme</span>
                  <p className="setting-desc">
                    Choose the base surface palette and contrast across Diskrete. Saved locally.
                  </p>
                </div>
                <div className="scenario-tile-grid scenario-tile-grid-4" role="group" aria-label="Workspace theme">
                  {WORKSPACE_THEMES.map((themeItem) => {
                    const isActive = (uiPrefs?.theme ?? "obsidian") === themeItem.id;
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

          <div className="appearance-block">
            <div className="appearance-block-head">
              <span className="setting-label">Accent Color</span>
              <p className="setting-desc">
                Highlight color paired with your selected workspace theme. Saved locally.
              </p>
            </div>
            <div className="scenario-tile-grid scenario-tile-grid-5">
              {ACCENT_PALETTES.map((pal) => {
                const isActive = uiPrefs?.accent === pal.id;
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
                  </button>
                );
              })}
            </div>
          </div>

          <div className="appearance-block">
            <div className="appearance-block-head">
              <span className="setting-label">Workspace Density</span>
              <p className="setting-desc">
                Choose between spacious download cards or a compact multi-column table. Saved locally.
              </p>
            </div>
            <div className="scenario-tile-grid scenario-tile-grid-2" role="group" aria-label="Workspace density">
              <button
                type="button"
                className={`scenario-tile scenario-tile-wide ${uiPrefs?.density === "compact" ? "is-active" : ""}`}
                data-testid="density-toggle-compact"
                aria-pressed={uiPrefs?.density === "compact"}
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
                className={`scenario-tile scenario-tile-wide ${uiPrefs?.density === "comfortable" ? "is-active" : ""}`}
                data-testid="density-toggle-comfortable"
                aria-pressed={uiPrefs?.density === "comfortable"}
                onClick={() => onUpdateDensity?.("comfortable")}
              >
                <span className="scenario-tile-icon-box" aria-hidden="true">
                  <svg viewBox="0 0 24 24" width="22" height="22" fill="none">
                    <rect x="3.5" y="4.5" width="17" height="6" rx="1.8" stroke="currentColor" strokeWidth="1.7" />
                    <rect x="3.5" y="13.5" width="17" height="6" rx="1.8" stroke="currentColor" strokeWidth="1.7" />
                  </svg>
                </span>
                <span className="scenario-tile-copy">
                  <span className="scenario-tile-title">Comfortable</span>
                  <span className="scenario-tile-sub">Expanded stacked cards</span>
                </span>
              </button>
            </div>
          </div>

          <div className="appearance-block">
            <div className="appearance-block-head">
              <span className="setting-label">Progress Display</span>
              <p className="setting-desc">
                Choose how download progress is shown in the torrent list. Saved locally.
              </p>
            </div>
            <div className="scenario-tile-grid scenario-tile-grid-2" role="group" aria-label="Progress display">
              <button
                type="button"
                className={`scenario-tile scenario-tile-wide ${(uiPrefs?.progressDisplay ?? "bar") === "bar" ? "is-active" : ""}`}
                data-testid="progress-display-bar"
                aria-pressed={(uiPrefs?.progressDisplay ?? "bar") === "bar"}
                onClick={() => onUpdateProgressDisplay?.("bar")}
              >
                <span className="scenario-tile-icon-box" aria-hidden="true">
                  <svg viewBox="0 0 24 24" width="22" height="22" fill="none">
                    <rect x="3.5" y="10" width="17" height="4" rx="2" stroke="currentColor" strokeWidth="1.6" />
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
                className={`scenario-tile scenario-tile-wide ${uiPrefs?.progressDisplay === "ratio" ? "is-active" : ""}`}
                data-testid="progress-display-ratio"
                aria-pressed={uiPrefs?.progressDisplay === "ratio"}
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

          <div className="appearance-block" data-testid="settings-behavior-panel">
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
            <div className="settings-list">
              {visibleDescriptors.length === 0 ? (
                <p className="muted-text settings-empty-msg">No settings match &ldquo;{searchQuery}&rdquo;.</p>
              ) : (
                visibleDescriptors.map(renderField)
              )}
            </div>
          )}

          {activeTab === "speed" && !isSearchingAll && capabilities.canManageAdminSettings && (
            <div className="schedule-card" data-testid="bandwidth-schedule-panel">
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
                    disabled={savingSchedule}
                    onClick={() =>
                      void Promise.resolve(
                        onSaveSchedule?.({
                          manual_override: false,
                          normal_limits: { download_kib_s: 0, upload_kib_s: 0 },
                        }),
                      )
                    }
                  >
                    Unlimited
                  </button>
                  <button
                    type="button"
                    className="btn-xs"
                    data-testid="speed-preset-balanced"
                    disabled={savingSchedule}
                    onClick={() =>
                      void Promise.resolve(
                        onSaveSchedule?.({
                          manual_override: false,
                          normal_limits: { download_kib_s: 5120, upload_kib_s: 1024 },
                        }),
                      )
                    }
                  >
                    Balanced (5 / 1 MiB/s)
                  </button>
                  <button
                    type="button"
                    className={`btn-xs ${scheduleInfo?.alt_active_now ? "is-active-preset" : ""}`}
                    data-testid="speed-preset-alt"
                    disabled={savingSchedule}
                    onClick={() =>
                      void Promise.resolve(onSaveSchedule?.({ manual_override: true }))
                    }
                  >
                    Quiet (Alt-Speed)
                  </button>
                  <button
                    type="button"
                    className="btn-xs"
                    data-testid="speed-preset-follow"
                    disabled={savingSchedule}
                    onClick={() =>
                      void Promise.resolve(onSaveSchedule?.({ clear_manual_override: true }))
                    }
                  >
                    Follow Schedule
                  </button>
                </div>
              </div>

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
                  Nightly (00:00–07:00)
                </button>
                <button
                  type="button"
                  className="btn-xs"
                  onClick={() => setLocalGridDraft(buildWorkdayGrid())}
                >
                  Workdays (09:00–17:00)
                </button>
                <button
                  type="button"
                  className="btn-xs btn-ghost"
                  onClick={() => setLocalGridDraft(buildEmptyGrid())}
                >
                  Clear grid
                </button>
              </div>

              <div className="schedule-grid" role="group" aria-label="Weekly Alt-Speed hours">
                <div className="schedule-grid-corner" aria-hidden="true" />
                {Array.from({ length: 24 }, (_, hr) => (
                  <div key={hr} className="schedule-hour-hdr" aria-hidden="true">
                    {hr % 3 === 0 ? String(hr).padStart(2, "0") : ""}
                  </div>
                ))}
                {WEEKDAY_LABELS.map((dayLabel, dayIdx) => (
                  <React.Fragment key={dayLabel}>
                    <div className="schedule-day-label">{dayLabel}</div>
                    {Array.from({ length: 24 }, (_, hourIdx) => {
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
                          onClick={() =>
                            setLocalGridDraft((prev) =>
                              prev.map((v, idx) => (idx === slot ? !v : v)),
                            )
                          }
                        />
                      );
                    })}
                  </React.Fragment>
                ))}
              </div>

              <div className="schedule-card-footer">
                <span className="muted-text">
                  {localGridDraft.filter(Boolean).length} scheduled hours/week (converted to UTC when saved)
                </span>
                <button
                  type="button"
                  className="btn-compact btn-primary"
                  data-testid="save-schedule-btn"
                  disabled={savingSchedule || !onSaveSchedule}
                  onClick={() => {
                    if (!onSaveSchedule) return;
                    setSavingSchedule(true);
                    void Promise.resolve(
                      onSaveSchedule({
                        enabled: scheduleEnabledDraft,
                        alt_limits: {
                          download_kib_s: altDlDraft,
                          upload_kib_s: altUlDraft,
                        },
                        hour_grid_utc: localHourGridToUtc(localGridDraft),
                      }),
                    ).finally(() => setSavingSchedule(false));
                  }}
                >
                  {savingSchedule ? "Saving..." : "Save Schedule"}
                </button>
              </div>
            </div>
          )}

          {activeTab === "downloads" && !isSearchingAll && (
            <div className="appearance-block" data-testid="settings-migration-card">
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
            <LifecycleSettingsSection
              transport={transport}
              capabilities={capabilities}
              onOpenOrphanSweeper={onOpenOrphanSweeper}
              onNotify={onNotify}
            />
          )}

          {activeTab === "remote" && !isSearchingAll && capabilities.canManageAdminSettings && (
            <div className="admin-danger-zone" data-testid="admin-controls-panel">
              <h3>Background Service</h3>
              <div className="admin-btn-row">
                <button type="button" className="btn-compact" onClick={() => void handleInspectVault()}>
                  Check Credentials Vault
                </button>
                <button
                  type="button"
                  className="btn-compact btn-danger"
                  onClick={() => void onShutdownDaemon()}
                >
                  Stop Background Service
                </button>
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

              <div className={`settings-footer-bar ${store.dirtyKeys.length > 0 ? "is-dirty" : ""}`}>
                <span className="settings-dirty-label" data-testid="settings-dirty-count">
                  {store.dirtyKeys.length === 0
                    ? "No unsaved changes · Local until applied"
                    : `${store.dirtyKeys.length} unsaved change${store.dirtyKeys.length === 1 ? "" : "s"} · Local until applied`}
                </span>
                <div className="footer-right-actions">
                  <button
                    type="button"
                    className="btn-compact"
                    disabled={store.dirtyKeys.length === 0 || applying}
                    onClick={onCancel}
                    data-testid="settings-cancel-btn"
                  >
                    Cancel
                  </button>
                  <button
                    type="button"
                    className="btn-primary"
                    disabled={applying || !capabilities.canManageAdminSettings || store.dirtyKeys.length === 0}
                    onClick={() => void onApply()}
                    data-testid="settings-apply-btn"
                  >
                    {applying ? "Applying..." : "Apply"}
                  </button>
                </div>
              </div>
            </div>
          )}
        </div>

        <aside className="settings-diagnostics-col" aria-label="Route status and tools">
          {activeTab === "privacy" && !isSearchingAll && (
            <>
              <div className="settings-diag-card auto-detect-card" data-testid="settings-auto-detect-card">
                <div className="settings-diag-eyebrow">Detected VPN Route</div>
                <div className="diag-route-summary">
                  <div className="auto-detect-label">
                    {bestVpn
                      ? "VPN adapter detected"
                      : detectedInterfaces.length > 0
                        ? `Adapters: ${detectedInterfaces.map((i) => i.name).join(", ")}`
                        : "No active VPN adapter detected"}
                  </div>
                  {bestVpn && <div className="diag-iface-name">{bestVpn.name}</div>}
                </div>
                <div className="diag-btn-row">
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

              <div className="settings-diag-card protection-defaults-bar" data-testid="protection-defaults-bar">
                <div className="settings-diag-eyebrow">Built-in protections</div>
                <div className="prot-checklist">
                  {builtinProtections.map((item) => (
                    <div key={item} className="prot-checklist-row">
                      <span>{item}</span>
                      <span className="prot-status-on">On</span>
                    </div>
                  ))}
                </div>
              </div>
            </>
          )}

          <div className="settings-tool-stack">
            <button
              type="button"
              className="settings-tool-btn"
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
              <span className="settings-tool-chevron" aria-hidden="true">›</span>
            </button>

            {capabilities.canManageTokensAndQr && (
              <button
                type="button"
                className="settings-tool-btn"
                onClick={onOpenPhonePairing}
                data-testid="open-phone-qr-btn"
              >
                <span>Phone QR &amp; Tokens</span>
                <span className="settings-tool-chevron" aria-hidden="true">›</span>
              </button>
            )}

            {capabilities.canManageLifecycle && onOpenOrphanSweeper && (
              <button
                type="button"
                className="settings-tool-btn"
                onClick={onOpenOrphanSweeper}
                data-testid="settings-tool-orphan-sweeper-btn"
              >
                <span>Orphan File Sweeper</span>
                <span className="settings-tool-chevron" aria-hidden="true">›</span>
              </button>
            )}

            {capabilities.canManageAdminSettings && onExportDiagnostics && (
              <button
                type="button"
                className="settings-tool-btn"
                disabled={diagExporting}
                onClick={() => {
                  setDiagExporting(true);
                  void Promise.resolve(onExportDiagnostics()).finally(() =>
                    setDiagExporting(false),
                  );
                }}
                data-testid="export-diagnostics-btn"
              >
                <span>
                  {diagExporting ? "Exporting Diagnostics..." : "Export Redacted Diagnostics"}
                </span>
                <span className="settings-tool-chevron" aria-hidden="true">›</span>
              </button>
            )}
          </div>
        </aside>
      </div>
    </section>
  );
};
