import React, { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { AddTorrentSheet, extractMagnetFromSearch } from "./components/AddTorrentSheet";
import { BrandWordmark, useBrandAnimationLatch } from "./components/BrandLogo";
import { ClusterDeleteModal, formatClusterDeleteToast, isLinkedClusterConflict, type ClusterDeleteTarget } from "./components/ClusterDeleteModal";
import { CommandPalette, type CommandPaletteAction } from "./components/CommandPalette";
import { CreateTorrentModal } from "./components/CreateTorrentModal";
import { DebugLogsModal } from "./components/DebugLogsModal";
import { FirstRunWizard } from "./components/FirstRunWizard";
import { InspectorPanel } from "./components/InspectorPanel";
import { LeakSelfTestModal } from "./components/LeakSelfTestModal";
import { MigrationWizard } from "./components/MigrationWizard";
import { OrphanSweeperModal } from "./components/OrphanSweeperModal";
import { PairIntakeScreen } from "./components/PairIntakeScreen";
import { PhonePairingModal } from "./components/PhonePairingModal";
import { PrivacyStatusPill } from "./components/PrivacyStatusPill";
import { SettingsView } from "./components/SettingsView";
import { SwarmTelemetryCard } from "./components/SwarmTelemetryCard";
import { orderTorrentsForDisplay, TorrentTable, type QueueGroupId } from "./components/TorrentTable";
import { TrackerManagerModal } from "./components/TrackerManagerModal";
import { canInstallUpdateInPlace } from "./components/UpdatesSettingsSection";
import { revealAndEscapeBidi } from "./security/filenameSafety";
import { getRbacCapabilities } from "./security/rbac";
import { runKillSwitchLeakSelfTest, type LeakProbeOverride } from "./state/leakSelfTest";
import {
  cancelSettingsDraft,
  cloneSettings,
  commitSettingsDraft,
  computeDirtyKeys,
  createSettingsStoreState,
  updateSettingsDraft,
  type TransactionalSettingsStore,
} from "./state/settingsStore";
import {
  ACCENT_PALETTES,
  DEFAULT_HIDDEN_COMPACT_COLUMNS,
  DEFAULT_INSPECTOR_HEIGHT_PX,
  loadUiPreferences,
  sanitizeInspectorHeight,
  saveUiPreferences,
  WORKSPACE_THEMES,
  type AccentPaletteId,
  type CompactColumnId,
  type ProgressDisplayMode,
  type UiDensity,
  type UiPreferences,
  type WorkspaceThemeId,
} from "./state/uiPreferences";
import { useTorrentSync } from "./state/useTorrentSync";
import {
  createDefaultTransport,
  DesktopBridgeControlTransport,
  type ControlTransport,
} from "./transport";
import type {
  AdminNetworkResponse,
  AutomationSchedulePatch,
  AutomationScheduleResponse,
  DetectedInterfaceInfo,
  IssuedCredential,
  LocalScannerInfo,
  RbacScope,
  StatusResponse,
  TorrentFilter,
  TorrentSortField,
  UpdateStatusSnapshot,
} from "./types/api";
import {
  DEFAULT_APP_SETTINGS,
  type AppSettings,
  type LeakSelfTestReport,
  type SettingsTabId,
} from "./types/settings";
import { formatBytes, formatSpeed } from "./utils/format";
import {
  buildCompletionNotificationContent,
  dispatchCompletionNotification,
  requestOsNotificationPermission,
} from "./utils/notifications";

export interface AppProps {
  transport?: ControlTransport;
  initialSettings?: AppSettings;
  initialWizardOpen?: boolean;
  initialView?: "torrents" | "settings";
  initialLocationHref?: string;
  initialSearchQuery?: string;
  isMobileLayoutOverride?: boolean;
  leakProbeOverride?: LeakProbeOverride;
  /** Interval for re-reading live privacy health from the daemon (ms). */
  privacyHealthPollMs?: number;
}

/**
 * How often the privacy watchdog re-reads `/status`. The pill must follow a tunnel that drops
 * (or an IPv6 route that appears) mid-session, not the snapshot taken at sign-in.
 */
export const DEFAULT_PRIVACY_HEALTH_POLL_MS = 5_000;

const WIZARD_DONE_KEY = "diskrete_wizard_completed_v1";
const LEGACY_WIZARD_DONE_KEYS = [
  "kovlisse_wizard_completed_v1",
  "anchorbit_wizard_completed_v1",
];

const QUEUE_FILTERS: Array<{ value: TorrentFilter; label: string }> = [
  { value: "all", label: "All" },
  { value: "active", label: "Active" },
  { value: "downloading", label: "Downloading" },
  { value: "seeding", label: "Seeding" },
  { value: "paused", label: "Paused" },
  { value: "completed", label: "Completed" },
  { value: "unregistered", label: "Unregistered" },
];

function detectMobileViewport(): boolean {
  if (typeof window === "undefined") return false;
  return window.innerWidth > 0 && window.innerWidth <= 768;
}

function detectCompactSidebarViewport(): boolean {
  if (typeof window === "undefined") return false;
  return window.innerWidth > 0 && window.innerWidth <= 680;
}

function readWizardCompleted(): boolean {
  try {
    return (
      typeof window !== "undefined" &&
      typeof window.localStorage !== "undefined" &&
      (window.localStorage.getItem(WIZARD_DONE_KEY) === "1" ||
        LEGACY_WIZARD_DONE_KEYS.some((k) => window.localStorage.getItem(k) === "1"))
    );
  } catch {
    return false;
  }
}

export const App: React.FC<AppProps> = ({
  transport: injectedTransport,
  initialSettings = DEFAULT_APP_SETTINGS,
  initialWizardOpen,
  initialView = "torrents",
  initialLocationHref,
  initialSearchQuery,
  isMobileLayoutOverride,
  leakProbeOverride,
  privacyHealthPollMs = DEFAULT_PRIVACY_HEALTH_POLL_MS,
}) => {
  const transport = useMemo(
    () => injectedTransport ?? createDefaultTransport(),
    [injectedTransport],
  );

  const [sessionCtx, setSessionCtx] = useState(() => transport.getSessionContext());
  const [statusInfo, setStatusInfo] = useState<StatusResponse | null>(null);
  const [privacyHealthStale, setPrivacyHealthStale] = useState(false);
  const [desktopEnvHydrated, setDesktopEnvHydrated] = useState(
    () => !(transport instanceof DesktopBridgeControlTransport),
  );
  const [adminNetworkHydrated, setAdminNetworkHydrated] = useState(false);
  const scheduleHydratedRef = useRef(false);
  const [activeView, setActiveView] = useState<"torrents" | "settings">(initialView);
  const [settingsTabRequest, setSettingsTabRequest] = useState<{
    tab: SettingsTabId;
    nonce: number;
  } | null>(null);
  const [updateSnapshot, setUpdateSnapshot] = useState<UpdateStatusSnapshot | null>(null);
  const [restartingForUpdate, setRestartingForUpdate] = useState(false);

  useEffect(() => {
    if (typeof document === "undefined") return;
    if (!sessionCtx.authenticated) {
      document.title = "Sign In | Diskrete";
    } else if (activeView === "settings") {
      document.title = "Settings | Diskrete";
    } else {
      document.title = "Downloads | Diskrete";
    }
  }, [sessionCtx.authenticated, activeView]);

  const [settingsStore, setSettingsStore] = useState<TransactionalSettingsStore>(() =>
    createSettingsStoreState(initialSettings),
  );
  const [detectedInterfaces, setDetectedInterfaces] = useState<DetectedInterfaceInfo[]>([]);
  const [localScanner, setLocalScanner] = useState<LocalScannerInfo | null>(null);
  const [uiPrefs, setUiPrefs] = useState<UiPreferences>(() => loadUiPreferences());

  useEffect(() => {
    if (typeof document === "undefined") return;
    document.documentElement.dataset.theme = uiPrefs.theme;
    document.documentElement.dataset.accent = uiPrefs.accent;
  }, [uiPrefs.theme, uiPrefs.accent]);

  useEffect(() => {
    if (typeof window === "undefined") return;
    void window.__BT_DESKTOP_BRIDGE__
      ?.setCloseToTray?.(Boolean(uiPrefs.closeToTray))
      .catch(() => undefined);
  }, [uiPrefs.closeToTray]);

  const [applyingSettings, setApplyingSettings] = useState(false);
  const [settingsStatusMsg, setSettingsStatusMsg] = useState<string | null>(null);
  const [settingsErrors, setSettingsErrors] = useState<string[]>([]);
  const [settingsSearch, setSettingsSearch] = useState("");
  const [scheduleInfo, setScheduleInfo] = useState<AutomationScheduleResponse | null>(null);
  const [commandPaletteOpen, setCommandPaletteOpen] = useState(false);
  const [sessionMenuOpen, setSessionMenuOpen] = useState(false);
  const sessionMenuRef = useRef<HTMLDivElement | null>(null);
  const [migrationOpen, setMigrationOpen] = useState(false);

  const [wizardOpen, setWizardOpen] = useState<boolean>(() => {
    if (initialWizardOpen !== undefined) return initialWizardOpen;
    return transport.mode === "ipc" && !readWizardCompleted();
  });
  const [leakModalOpen, setLeakModalOpen] = useState(false);
  const [lastLeakReport, setLastLeakReport] = useState<LeakSelfTestReport | null>(null);
  const [debugLogsOpen, setDebugLogsOpen] = useState(false);
  const [debugModeEnabled, setDebugModeEnabled] = useState(false);
  const [pairingModalOpen, setPairingModalOpen] = useState(false);
  const [createModalOpen, setCreateModalOpen] = useState(false);
  const [trackerModalOpen, setTrackerModalOpen] = useState(false);
  const [orphanModalOpen, setOrphanModalOpen] = useState(false);
  const [clusterDeleteTarget, setClusterDeleteTarget] = useState<ClusterDeleteTarget | null>(null);
  const [addSheetOpen, setAddSheetOpen] = useState<boolean>(() => {
    const q = initialSearchQuery ?? (typeof window !== "undefined" ? window.location.search : "");
    return Boolean(q && extractMagnetFromSearch(q));
  });

  const [isMobileLayout, setIsMobileLayout] = useState<boolean>(
    () => isMobileLayoutOverride ?? detectMobileViewport(),
  );
  const [isCompactSidebar, setIsCompactSidebar] = useState<boolean>(
    () => isMobileLayoutOverride ?? detectCompactSidebarViewport(),
  );

  const [filter, setFilter] = useState<TorrentFilter>("all");
  const [search, setSearch] = useState("");
  const [sort, setSort] = useState<TorrentSortField>("id");
  const [desc, setDesc] = useState(false);
  const [serverPaged, setServerPaged] = useState(false);
  const [offset, setOffset] = useState(0);
  const [limit] = useState(100);
  const [selectedTorrentId, setSelectedTorrentId] = useState<number | null>(null);
  const [collapsedGroups, setCollapsedGroups] = useState<ReadonlySet<QueueGroupId>>(
    () => new Set(),
  );
  const handleToggleGroup = useCallback((groupId: QueueGroupId) => {
    setCollapsedGroups((prev) => {
      const next = new Set(prev);
      if (next.has(groupId)) {
        next.delete(groupId);
      } else {
        next.add(groupId);
      }
      return next;
    });
  }, []);
  const [actionError, setActionError] = useState<string | null>(null);
  const [toast, setToast] = useState<{
    id: number;
    message: string;
    tone: "info" | "success" | "warn";
  } | null>(null);
  const toastTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const toastSeqRef = useRef(0);
  const { isAnimating: isBrandAnimating, triggerAnimation: triggerBrandAnimation } =
    useBrandAnimationLatch();

  const showToast = useCallback(
    (message: string, tone: "info" | "success" | "warn" = "info") => {
      if (toastTimerRef.current) {
        clearTimeout(toastTimerRef.current);
      }
      const id = ++toastSeqRef.current;
      setToast({ id, message, tone });
      toastTimerRef.current = setTimeout(() => {
        setToast((cur) => (cur?.id === id ? null : cur));
      }, 2800);
    },
    [],
  );

  useEffect(() => {
    return () => {
      if (toastTimerRef.current) {
        clearTimeout(toastTimerRef.current);
      }
    };
  }, []);

  useEffect(() => {
    if (isMobileLayoutOverride !== undefined) {
      setIsMobileLayout(isMobileLayoutOverride);
      setIsCompactSidebar(isMobileLayoutOverride);
      return;
    }
    const onResize = () => {
      setIsMobileLayout(detectMobileViewport());
      setIsCompactSidebar(detectCompactSidebarViewport());
    };
    window.addEventListener("resize", onResize);
    return () => window.removeEventListener("resize", onResize);
  }, [isMobileLayoutOverride]);

  useEffect(() => {
    setAdminNetworkHydrated(false);
    scheduleHydratedRef.current = false;
    if (transport instanceof DesktopBridgeControlTransport) {
      setDesktopEnvHydrated(false);
      let cancelled = false;
      transport
        .initEnvironment()
        .then((ctx) => {
          if (cancelled) return;
          setSessionCtx(ctx);
          setDesktopEnvHydrated(true);
        })
        .catch(() => undefined);
      return () => {
        cancelled = true;
      };
    }
    setDesktopEnvHydrated(true);
    return undefined;
  }, [transport]);

  const applyAdminNetworkSnapshot = useCallback((resp: AdminNetworkResponse) => {
    if (Array.isArray(resp.detected_interfaces)) {
      setDetectedInterfaces(resp.detected_interfaces);
    }
    if (resp.local_scanner) {
      setLocalScanner(resp.local_scanner);
    }
    setSettingsStore((prev) => {
      if (prev.dirtyKeys.length > 0) {
        return prev;
      }
      const next = cloneSettings(prev.committed);
      const det = resp.live_policy_details;
      if (det) {
        if (det.mode !== "unconfigured") {
          next.compartmentMode = det.mode;
        }
        if (typeof det.vpn_interface_name === "string") {
          next.vpnInterfaceName = det.vpn_interface_name;
        }
        if (typeof det.strict_kill_switch === "boolean") {
          next.strictKillSwitch = det.strict_kill_switch;
        }
        if (typeof det.suppress_v6_if_v4_only === "boolean") {
          next.suppressV6IfV4Only = det.suppress_v6_if_v4_only;
        }
        if (det.address_family) {
          next.addressFamily = det.address_family;
        }
        if (det.dns_policy) {
          next.dnsPolicy = det.dns_policy;
        }
        if (typeof det.doh_or_dot_endpoints === "string") {
          next.dohOrDotEndpoints = det.doh_or_dot_endpoints;
        }
        if (typeof det.socks5_host === "string") {
          next.socks5Host = det.socks5_host;
        }
        if (typeof det.socks5_port === "number" && det.socks5_port > 0) {
          next.socks5Port = det.socks5_port;
        }
        if (typeof det.socks5_proxy_hostnames === "boolean") {
          next.socks5ProxyHostnames = det.socks5_proxy_hostnames;
        }
        if (typeof det.socks5_udp_associate === "boolean") {
          next.socks5UdpAssociate = det.socks5_udp_associate;
        }
        if (typeof det.socks5_bind_interface === "string") {
          next.socks5BindInterface = det.socks5_bind_interface;
        }
        if (typeof det.i2p_sam_endpoint === "string") {
          next.i2pSamEndpoint = det.i2p_sam_endpoint;
        }
      }
      if (resp.network && typeof resp.network === "object") {
        const net = resp.network as Record<string, unknown>;
        if (typeof net.staging_dir === "string") {
          next.stagingDir = net.staging_dir;
        }
        if (typeof net.vpn_nat_pmp_enabled === "boolean") {
          next.vpnNatPmpEnabled = net.vpn_nat_pmp_enabled;
        }
        if (typeof net.vpn_nat_pmp_gateway === "string") {
          next.vpnNatPmpGateway = net.vpn_nat_pmp_gateway;
        }
      }
      if (Array.isArray(resp.approved_save_roots) && resp.approved_save_roots.length > 0) {
        next.approvedSaveRoots = [...resp.approved_save_roots];
      }
      if (typeof resp.default_save_path === "string" && resp.default_save_path.trim().length > 0) {
        const reportedDefault = resp.default_save_path;
        if (
          reportedDefault === DEFAULT_APP_SETTINGS.defaultSavePath &&
          next.approvedSaveRoots.length > 0 &&
          !next.approvedSaveRoots.includes(reportedDefault)
        ) {
          next.defaultSavePath = next.approvedSaveRoots[0] ?? reportedDefault;
        } else {
          next.defaultSavePath = reportedDefault;
        }
      } else if (
        next.approvedSaveRoots.length > 0 &&
        next.defaultSavePath === DEFAULT_APP_SETTINGS.defaultSavePath
      ) {
        next.defaultSavePath = next.approvedSaveRoots[0] ?? next.defaultSavePath;
      }
      return createSettingsStoreState(next);
    });
    if (Array.isArray(resp.approved_save_roots) && resp.approved_save_roots.length > 0) {
      const nextRoots = [...resp.approved_save_roots];
      setSessionCtx((prev) => ({
        ...prev,
        approvedSaveRoots: nextRoots,
      }));
    }
  }, []);

  const capabilities = useMemo(
    () => getRbacCapabilities(sessionCtx.scope, sessionCtx.allowStandardRemoteDeleteFiles),
    [sessionCtx.scope, sessionCtx.allowStandardRemoteDeleteFiles],
  );

  const refreshAdminNetwork = useCallback(async () => {
    if (!sessionCtx.authenticated || !capabilities.canManageAdminSettings || !transport.getAdminNetwork) {
      return;
    }
    try {
      const resp = await transport.getAdminNetwork();
      applyAdminNetworkSnapshot(resp);
    } catch {
      // Non-fatal; local UI continues with current defaults
    }
  }, [
    sessionCtx.authenticated,
    capabilities.canManageAdminSettings,
    transport,
    applyAdminNetworkSnapshot,
  ]);

  const handleApprovedRootAuthorized = useCallback(
    (picked: string) => {
      setSessionCtx((prev) =>
        prev.approvedSaveRoots.includes(picked)
          ? prev
          : { ...prev, approvedSaveRoots: [...prev.approvedSaveRoots, picked] },
      );
      setSettingsStore((prev) => {
        const rootsWereDirty = prev.dirtyKeys.includes("approvedSaveRoots");
        const nextCommitted = cloneSettings(prev.committed);
        const nextDraft = cloneSettings(prev.draft);
        if (!nextCommitted.approvedSaveRoots.includes(picked)) {
          nextCommitted.approvedSaveRoots = [...nextCommitted.approvedSaveRoots, picked];
        }
        if (!rootsWereDirty) {
          nextDraft.approvedSaveRoots = [...nextCommitted.approvedSaveRoots];
        } else if (!nextDraft.approvedSaveRoots.includes(picked)) {
          nextDraft.approvedSaveRoots = [...nextDraft.approvedSaveRoots, picked];
        }
        return {
          ...prev,
          committed: nextCommitted,
          draft: nextDraft,
          dirtyKeys: computeDirtyKeys(nextCommitted, nextDraft),
        };
      });
      void refreshAdminNetwork();
    },
    [refreshAdminNetwork],
  );

  const handleApprovedRootsReplaced = useCallback(
    (roots: string[]) => {
      const nextRoots = [...roots];
      setSessionCtx((prev) => ({ ...prev, approvedSaveRoots: nextRoots }));
      setSettingsStore((prev) => {
        const defaultWasDirty = prev.dirtyKeys.includes("defaultSavePath");
        const prevCommittedDefault = prev.committed.defaultSavePath;
        const nextCommitted = cloneSettings(prev.committed);
        const nextDraft = cloneSettings(prev.draft);
        nextCommitted.approvedSaveRoots = [...nextRoots];
        nextDraft.approvedSaveRoots = [...nextRoots];
        if (nextRoots.length > 0 && !nextRoots.includes(nextCommitted.defaultSavePath)) {
          const fallbackDefault = nextRoots[0] ?? nextCommitted.defaultSavePath;
          nextCommitted.defaultSavePath = fallbackDefault;
          if (!defaultWasDirty || nextDraft.defaultSavePath === prevCommittedDefault) {
            nextDraft.defaultSavePath = fallbackDefault;
          }
        }
        return {
          ...prev,
          committed: nextCommitted,
          draft: nextDraft,
          dirtyKeys: computeDirtyKeys(nextCommitted, nextDraft),
        };
      });
      void refreshAdminNetwork();
    },
    [refreshAdminNetwork],
  );

  useEffect(() => {
    if (!sessionCtx.authenticated) {
      setStatusInfo(null);
      setPrivacyHealthStale(false);
      setAdminNetworkHydrated(false);
      setUpdateSnapshot(null);
      setDebugModeEnabled(false);
      scheduleHydratedRef.current = false;
    }
  }, [sessionCtx.authenticated]);

  // Live privacy watchdog: keep re-reading daemon health. A failed read means the last-known
  // "protected" state can no longer be trusted, so it is flagged stale instead of left green.
  useEffect(() => {
    if (!sessionCtx.authenticated || privacyHealthPollMs <= 0) return;
    let cancelled = false;
    let inFlight = false;
    let requestSeq = 0;
    const timer = window.setInterval(() => {
      if (inFlight) return;
      inFlight = true;
      const seq = ++requestSeq;
      transport
        .getStatus()
        .then((resp) => {
          if (cancelled || seq !== requestSeq) return;
          setStatusInfo(resp);
          setPrivacyHealthStale(false);
        })
        .catch(() => {
          if (!cancelled && seq === requestSeq) {
            setPrivacyHealthStale(true);
          }
        })
        .finally(() => {
          inFlight = false;
        });
    }, privacyHealthPollMs);
    return () => {
      cancelled = true;
      window.clearInterval(timer);
    };
  }, [transport, sessionCtx.authenticated, privacyHealthPollMs]);

  const {
    deltaState,
    visibleTorrents,
    downloadRatesById,
    uploadRatesById,
    wsState,
    serverPage,
    refreshServerPage,
  } = useTorrentSync({
    transport,
    enabled: sessionCtx.authenticated,
    filter,
    search,
    sort,
    desc,
    serverPaged,
    offset,
    limit,
  });

  const autoCheckUpdatesEnabled = Boolean(updateSnapshot?.config?.auto_check_enabled);

  // Read cached updater status locally (zero outbound network traffic) and refresh periodically
  // only when the user opted into automatic background checks so staged updates surface cleanly.
  useEffect(() => {
    if (!sessionCtx.authenticated || !capabilities.canManageUpdates || !transport.getUpdateStatus) {
      return;
    }
    let cancelled = false;
    const refreshLocalUpdateStatus = () => {
      void transport
        .getUpdateStatus?.()
        .then((snap) => {
          if (!cancelled) {
            setUpdateSnapshot(snap);
          }
        })
        .catch(() => undefined);
    };
    refreshLocalUpdateStatus();
    if (!autoCheckUpdatesEnabled) {
      return () => {
        cancelled = true;
      };
    }
    const timer = window.setInterval(refreshLocalUpdateStatus, 60_000);
    return () => {
      cancelled = true;
      window.clearInterval(timer);
    };
  }, [
    sessionCtx.authenticated,
    capabilities.canManageUpdates,
    transport,
    autoCheckUpdatesEnabled,
  ]);

  useEffect(() => {
    if (!sessionCtx.authenticated || !capabilities.canManageAdminSettings || !transport.getDebugLogs) {
      return;
    }
    let cancelled = false;
    void transport
      .getDebugLogs(1)
      .then((snap) => {
        if (!cancelled) {
          setDebugModeEnabled(Boolean(snap.enabled));
        }
      })
      .catch(() => undefined);
    return () => {
      cancelled = true;
    };
  }, [sessionCtx.authenticated, capabilities.canManageAdminSettings, transport]);

  const needsStatusHydration = statusInfo === null;
  const needsAdminNetworkHydration =
    capabilities.canManageAdminSettings &&
    Boolean(transport.getAdminNetwork) &&
    !adminNetworkHydrated;
  const needsDesktopEnvHydration =
    !desktopEnvHydrated && transport instanceof DesktopBridgeControlTransport;

  useEffect(() => {
    if (!sessionCtx.authenticated) return;
    const needsSchedule =
      capabilities.canManageAdminSettings &&
      Boolean(transport.getAutomationSchedule) &&
      !scheduleHydratedRef.current;
    if (
      !needsStatusHydration &&
      !needsAdminNetworkHydration &&
      !needsDesktopEnvHydration &&
      !needsSchedule
    ) {
      return;
    }
    let cancelled = false;
    let timer: ReturnType<typeof setTimeout> | null = null;
    let attempt = 0;
    let pendingStatus = needsStatusHydration;
    let pendingAdminNetwork = needsAdminNetworkHydration;
    let pendingDesktopEnv = needsDesktopEnvHydration;

    const runHydration = async () => {
      const tasks: Promise<void>[] = [];
      if (pendingDesktopEnv && transport instanceof DesktopBridgeControlTransport) {
        tasks.push(
          transport
            .initEnvironment()
            .then((ctx) => {
              if (cancelled) return;
              pendingDesktopEnv = false;
              setSessionCtx(ctx);
              setDesktopEnvHydrated(true);
            })
            .catch(() => undefined),
        );
      }
      if (pendingStatus) {
        tasks.push(
          transport
            .getStatus()
            .then((resp) => {
              if (cancelled) return;
              pendingStatus = false;
              setStatusInfo(resp);
              setPrivacyHealthStale(false);
              if (initialWizardOpen === undefined && resp.compartment_policy === "unconfigured") {
                setWizardOpen(true);
              }
            })
            .catch(() => undefined),
        );
      }
      if (pendingAdminNetwork && transport.getAdminNetwork) {
        tasks.push(
          transport
            .getAdminNetwork()
            .then((resp) => {
              if (cancelled) return;
              pendingAdminNetwork = false;
              applyAdminNetworkSnapshot(resp);
              setAdminNetworkHydrated(true);
            })
            .catch(() => undefined),
        );
      }
      if (
        capabilities.canManageAdminSettings &&
        transport.getAutomationSchedule &&
        !scheduleHydratedRef.current
      ) {
        tasks.push(
          transport
            .getAutomationSchedule()
            .then((resp) => {
              if (cancelled) return;
              scheduleHydratedRef.current = true;
              setScheduleInfo(resp);
            })
            .catch(() => undefined),
        );
      }
      await Promise.all(tasks);
      if (!cancelled && (pendingStatus || pendingAdminNetwork || pendingDesktopEnv)) {
        const delayMs = Math.min(2000, 500 * 2 ** Math.min(attempt, 2));
        attempt += 1;
        timer = setTimeout(() => {
          void runHydration();
        }, delayMs);
      }
    };

    void runHydration();
    return () => {
      cancelled = true;
      if (timer !== null) {
        clearTimeout(timer);
      }
    };
  }, [
    transport,
    sessionCtx.authenticated,
    capabilities.canManageAdminSettings,
    applyAdminNetworkSnapshot,
    initialWizardOpen,
    needsStatusHydration,
    needsAdminNetworkHydration,
    needsDesktopEnvHydration,
    wsState,
  ]);

  const finishedTrackerRef = useRef<{ seeded: boolean; ids: Set<number> }>({
    seeded: false,
    ids: new Set(),
  });
  useEffect(() => {
    if (!sessionCtx.authenticated || deltaState.rid === 0) {
      return;
    }
    const curFinished = new Set<number>();
    const newlyCompleted: Array<{ id: number; name: string }> = [];
    for (const t of deltaState.byId.values()) {
      if (t.is_finished) {
        curFinished.add(t.id);
        if (finishedTrackerRef.current.seeded && !finishedTrackerRef.current.ids.has(t.id)) {
          newlyCompleted.push({ id: t.id, name: t.name });
        }
      }
    }
    finishedTrackerRef.current = { seeded: true, ids: curFinished };

    if (newlyCompleted.length > 0 && uiPrefs.notifyOnComplete !== false) {
      const mask = uiPrefs.maskNotificationTitles !== false;
      const sample = newlyCompleted[0];
      if (sample) {
        const notice = buildCompletionNotificationContent(sample.name, mask);
        showToast(
          newlyCompleted.length === 1
            ? `${notice.title}: ${notice.body}`
            : `${newlyCompleted.length} downloads completed`,
          "success",
        );
        dispatchCompletionNotification(sample.name, uiPrefs);
      }
    }
  }, [
    sessionCtx.authenticated,
    deltaState.rid,
    deltaState.byId,
    uiPrefs.notifyOnComplete,
    uiPrefs.maskNotificationTitles,
    showToast,
  ]);

  const queueCounts = useMemo<Record<TorrentFilter, number>>(() => {
    let active = 0;
    let downloading = 0;
    let seeding = 0;
    let paused = 0;
    let completed = 0;
    let unregistered = 0;
    for (const t of deltaState.byId.values()) {
      if (!t.paused) {
        active += 1;
        if (!t.is_finished && !t.is_seeding) {
          downloading += 1;
        }
        if (t.is_seeding) {
          seeding += 1;
        }
      } else {
        paused += 1;
      }
      if (t.is_finished || t.is_seeding) {
        completed += 1;
      }
      if (t.has_unregistered_tracker) {
        unregistered += 1;
      }
    }
    return {
      all: Math.max(deltaState.stats.total_torrents, deltaState.byId.size),
      active,
      downloading,
      seeding,
      paused,
      completed,
      unregistered,
    };
  }, [deltaState.byId, deltaState.stats.total_torrents]);

  const selectedTorrent = useMemo(
    () =>
      selectedTorrentId !== null
        ? deltaState.byId.get(selectedTorrentId) ??
          visibleTorrents.find((t) => t.id === selectedTorrentId) ??
          null
        : null,
    [selectedTorrentId, deltaState.byId, visibleTorrents],
  );

  const approvedSaveRoots = useMemo(() => {
    const fromSettings = settingsStore.committed.approvedSaveRoots;
    if (
      sessionCtx.approvedSaveRoots.length > 0 &&
      sessionCtx.approvedSaveRoots[0] !== "/downloads" &&
      fromSettings.length === DEFAULT_APP_SETTINGS.approvedSaveRoots.length &&
      fromSettings[0] === DEFAULT_APP_SETTINGS.approvedSaveRoots[0]
    ) {
      return sessionCtx.approvedSaveRoots;
    }
    if (fromSettings.length > 0) return fromSettings;
    return sessionCtx.approvedSaveRoots;
  }, [settingsStore.committed.approvedSaveRoots, sessionCtx.approvedSaveRoots]);

  useEffect(() => {
    if (!sessionMenuOpen) return;
    const onPointerDown = (e: PointerEvent) => {
      if (sessionMenuRef.current && !sessionMenuRef.current.contains(e.target as Node)) {
        setSessionMenuOpen(false);
      }
    };
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        setSessionMenuOpen(false);
      }
    };
    document.addEventListener("pointerdown", onPointerDown);
    document.addEventListener("keydown", onKeyDown);
    return () => {
      document.removeEventListener("pointerdown", onPointerDown);
      document.removeEventListener("keydown", onKeyDown);
    };
  }, [sessionMenuOpen]);

  const handleAuthenticated = useCallback(
    (_cred: IssuedCredential | { bearerToken: string; scope: RbacScope }) => {
      setSessionCtx(transport.getSessionContext());
    },
    [transport],
  );

  const handleSignOut = useCallback(() => {
    void transport.logout?.().catch(() => undefined);
    transport.clearCredentials();
    setSessionCtx(transport.getSessionContext());
    setStatusInfo(null);
  }, [transport]);

  const getTorrentLabel = useCallback(
    (id: number): string => {
      const t = deltaState.byId.get(id) ?? visibleTorrents.find((item) => item.id === id);
      return t?.name ? revealAndEscapeBidi(t.name).safeDisplayName : `#${id}`;
    },
    [deltaState.byId, visibleTorrents],
  );

  const handlePause = useCallback(
    async (id: number) => {
      setActionError(null);
      try {
        await transport.pauseTorrent(id);
        showToast(`Paused ${getTorrentLabel(id)}`, "info");
        if (serverPaged) await refreshServerPage();
      } catch (err) {
        setActionError(err instanceof Error ? err.message : "Pause failed");
      }
    },
    [transport, serverPaged, refreshServerPage, showToast, getTorrentLabel],
  );

  const handleResume = useCallback(
    async (id: number) => {
      setActionError(null);
      try {
        await transport.resumeTorrent(id);
        showToast(`Resumed ${getTorrentLabel(id)}`, "success");
        if (serverPaged) await refreshServerPage();
      } catch (err) {
        setActionError(err instanceof Error ? err.message : "Resume failed");
      }
    },
    [transport, serverPaged, refreshServerPage, showToast, getTorrentLabel],
  );

  const handleRecheck = useCallback(
    async (id: number) => {
      setActionError(null);
      try {
        await transport.recheckTorrent(id);
        showToast(`Verifying pieces for ${getTorrentLabel(id)}...`, "info");
      } catch (err) {
        setActionError(err instanceof Error ? err.message : "Recheck failed");
      }
    },
    [transport, showToast, getTorrentLabel],
  );

  const handleRemove = useCallback(
    async (id: number, deleteFiles: boolean) => {
      setActionError(null);
      const label = getTorrentLabel(id);
      if (deleteFiles && capabilities.canInspectCluster && transport.getTorrentCluster) {
        try {
          const cluster = await transport.getTorrentCluster(id);
          if (cluster.linked_siblings.length > 0) {
            setClusterDeleteTarget({ torrentId: id, torrentName: label, initialCluster: cluster });
            return;
          }
        } catch {
          // Fall through to DELETE; reactive 409 linked_cluster_conflict still guards linked files.
        }
      }
      try {
        await transport.removeTorrent(id, deleteFiles);
        if (selectedTorrentId === id) {
          setSelectedTorrentId(null);
        }
        showToast(
          deleteFiles ? `Removed ${label} and deleted files` : `Removed ${label}`,
          "info",
        );
        if (serverPaged) await refreshServerPage();
      } catch (err) {
        if (deleteFiles && isLinkedClusterConflict(err)) {
          setClusterDeleteTarget({ torrentId: id, torrentName: label, initialSiblings: err.siblings ?? [], fromConflict: true });
          return;
        }
        setActionError(err instanceof Error ? err.message : "Remove failed");
      }
    },
    [transport, capabilities.canInspectCluster, selectedTorrentId, serverPaged, refreshServerPage, showToast, getTorrentLabel],
  );

  const handleSelectTorrentFiles = useCallback(
    async (id: number, selectedIndices: number[], resume: boolean) => {
      if (!transport.selectTorrentFiles) return;
      setActionError(null);
      try {
        await transport.selectTorrentFiles(id, { selected_indices: selectedIndices, resume });
        showToast(`Started download for ${getTorrentLabel(id)}`, "success");
        if (serverPaged) await refreshServerPage();
      } catch (err) {
        setActionError(err instanceof Error ? err.message : "File selection failed");
      }
    },
    [transport, serverPaged, refreshServerPage, showToast, getTorrentLabel],
  );

  const handleReleaseQuarantine = useCallback(
    async (id: number) => {
      if (!transport.releaseTorrentQuarantine) return;
      setActionError(null);
      try {
        await transport.releaseTorrentQuarantine(id);
        showToast(`Released ${getTorrentLabel(id)} to library`, "success");
        if (serverPaged) await refreshServerPage();
      } catch (err) {
        setActionError(err instanceof Error ? err.message : "Release quarantine failed");
      }
    },
    [transport, serverPaged, refreshServerPage, showToast, getTorrentLabel],
  );

  const handleUpdateSettingField = useCallback(
    <K extends keyof AppSettings>(key: K, value: AppSettings[K]) => {
      setSettingsStatusMsg(null);
      setSettingsErrors([]);
      setSettingsStore((prev) => updateSettingsDraft(prev, key, value));
    },
    [],
  );

  const handleCancelSettings = useCallback(() => {
    setSettingsStatusMsg(null);
    setSettingsErrors([]);
    setSettingsStore((prev) => cancelSettingsDraft(prev));
    showToast("Unsaved changes discarded", "info");
  }, [showToast]);

  const syncAfterRespawn = useCallback(async () => {
    for (let attempt = 0; attempt < 8; attempt += 1) {
      try {
        const st = await transport.getStatus();
        setStatusInfo(st);
        if (!st.respawn_required) {
          await refreshAdminNetwork();
          return;
        }
      } catch {
        // Engine may be briefly swapping during supervisor respawn.
      }
      await new Promise((resolve) => window.setTimeout(resolve, 150));
    }
    await refreshAdminNetwork();
  }, [transport, refreshAdminNetwork]);

  const handleApplySettings = useCallback(async () => {
    setApplyingSettings(true);
    setSettingsStatusMsg(null);
    setSettingsErrors([]);
    try {
      const result = await commitSettingsDraft(
        settingsStore,
        transport,
        capabilities.canManageAdminSettings,
        capabilities.canUseCustomSavePath,
      );
      if (result.ok) {
        setSettingsStore(result.nextState);
        const msg =
          result.respawnRequired && transport.mode === "ipc"
            ? "Settings saved: reloading background service with your updated route."
            : result.restartRequired
              ? "Settings saved: restart the background service for network changes to take effect."
              : "Settings saved.";
        setSettingsStatusMsg(msg);
        showToast(msg, "success");
        if (result.respawnRequired) {
          void syncAfterRespawn();
        }
      } else {
        if (result.nextState) {
          setSettingsStore(result.nextState);
        }
        setSettingsErrors(result.errors);
        if (result.respawnRequired) {
          void syncAfterRespawn();
        }
      }
    } catch (err) {
      setSettingsErrors([
        err instanceof Error ? err.message : "Failed to apply settings to daemon",
      ]);
    } finally {
      setApplyingSettings(false);
    }
  }, [
    settingsStore,
    transport,
    capabilities.canManageAdminSettings,
    capabilities.canUseCustomSavePath,
    showToast,
    syncAfterRespawn,
  ]);

  const handleWizardComplete = useCallback(
    (nextSettings: AppSettings) => {
      const clean = cloneSettings(nextSettings);
      setSettingsStore(createSettingsStoreState(clean));
      setWizardOpen(false);
      try {
        if (typeof window !== "undefined" && typeof window.localStorage !== "undefined") {
          window.localStorage.setItem(WIZARD_DONE_KEY, "1");
        }
      } catch {
        // Ignore storage quota errors
      }
      void syncAfterRespawn();
    },
    [syncAfterRespawn],
  );

  const handleWizardDismiss = useCallback(() => {
    setWizardOpen(false);
    try {
      if (typeof window !== "undefined" && typeof window.localStorage !== "undefined") {
        window.localStorage.setItem(WIZARD_DONE_KEY, "1");
      }
    } catch {
      // Ignore
    }
  }, []);

  const handleUpdateTheme = useCallback(
    (theme: WorkspaceThemeId) => {
      setUiPrefs((prev) => {
        const next = { ...prev, theme };
        saveUiPreferences(next);
        return next;
      });
      const label = WORKSPACE_THEMES.find((t) => t.id === theme)?.label ?? theme;
      showToast(`Theme set to ${label}`, "info");
    },
    [showToast],
  );

  const handleUpdateAccent = useCallback(
    (accent: AccentPaletteId) => {
      setUiPrefs((prev) => {
        const next = { ...prev, accent };
        saveUiPreferences(next);
        return next;
      });
      const label = ACCENT_PALETTES.find((p) => p.id === accent)?.label ?? accent;
      showToast(`Accent color set to ${label}`, "info");
    },
    [showToast],
  );

  const handleUpdateDensity = useCallback(
    (density: UiDensity) => {
      setUiPrefs((prev) => {
        const next = { ...prev, density };
        saveUiPreferences(next);
        return next;
      });
      showToast(
        `Switched to ${density === "compact" ? "Compact" : "Comfortable"} layout`,
        "info",
      );
    },
    [showToast],
  );

  const handleUpdateProgressDisplay = useCallback(
    (progressDisplay: ProgressDisplayMode) => {
      setUiPrefs((prev) => {
        const next = { ...prev, progressDisplay };
        saveUiPreferences(next);
        return next;
      });
      showToast(
        `Switched progress display to ${progressDisplay === "bar" ? "Progress Bar" : "Downloaded / Total"}`,
        "info",
      );
    },
    [showToast],
  );

  const handleUpdateColumnWidth = useCallback((col: CompactColumnId, widthPx: number) => {
    setUiPrefs((prev) => {
      const next: UiPreferences = {
        ...prev,
        compactColumnWidths: { ...prev.compactColumnWidths, [col]: widthPx },
      };
      saveUiPreferences(next);
      return next;
    });
  }, []);

  const handleUpdateInspectorHeight = useCallback((heightPx: number) => {
    const sanitized = sanitizeInspectorHeight(heightPx);
    if (sanitized === undefined) return;
    setUiPrefs((prev) => {
      if (prev.inspectorHeightPx === sanitized) return prev;
      const next: UiPreferences = {
        ...prev,
        inspectorHeightPx: sanitized,
      };
      saveUiPreferences(next);
      return next;
    });
  }, []);

  const handleToggleColumnVisibility = useCallback((col: CompactColumnId) => {
    if (col === "name") return;
    setUiPrefs((prev) => {
      const current = prev.hiddenCompactColumns ?? DEFAULT_HIDDEN_COMPACT_COLUMNS;
      const nextHidden = current.includes(col)
        ? current.filter((c) => c !== col)
        : [...current, col];
      const matchesDefault =
        nextHidden.length === DEFAULT_HIDDEN_COMPACT_COLUMNS.length &&
        DEFAULT_HIDDEN_COMPACT_COLUMNS.every((d) => nextHidden.includes(d));
      const next: UiPreferences = {
        ...prev,
        hiddenCompactColumns: matchesDefault ? undefined : nextHidden,
      };
      saveUiPreferences(next);
      return next;
    });
  }, []);

  const handleResetColumns = useCallback(() => {
    setUiPrefs((prev) => {
      const next: UiPreferences = {
        theme: prev.theme,
        accent: prev.accent,
        density: prev.density,
        progressDisplay: prev.progressDisplay,
        closeToTray: prev.closeToTray,
        notifyOnComplete: prev.notifyOnComplete,
        maskNotificationTitles: prev.maskNotificationTitles,
      };
      saveUiPreferences(next);
      return next;
    });
    showToast("Table columns reset to defaults", "info");
  }, [showToast]);

  const handleUpdateCloseToTray = useCallback(
    (closeToTray: boolean) => {
      setUiPrefs((prev) => {
        const next = { ...prev, closeToTray };
        saveUiPreferences(next);
        return next;
      });
      showToast(
        closeToTray
          ? "Window will minimize to tray on close"
          : "Closing window will exit Diskrete",
        "info",
      );
    },
    [showToast],
  );

  const handleUpdateNotifyOnComplete = useCallback(
    (notifyOnComplete: boolean) => {
      setUiPrefs((prev) => {
        const next = { ...prev, notifyOnComplete };
        saveUiPreferences(next);
        return next;
      });
      if (notifyOnComplete) {
        void requestOsNotificationPermission();
        showToast("Completion notifications enabled", "info");
      } else {
        showToast("Completion notifications disabled", "info");
      }
    },
    [showToast],
  );

  const handleUpdateMaskNotifications = useCallback(
    (maskNotificationTitles: boolean) => {
      setUiPrefs((prev) => {
        const next = { ...prev, maskNotificationTitles };
        saveUiPreferences(next);
        return next;
      });
      showToast(
        maskNotificationTitles
          ? "Torrent titles hidden inside notifications"
          : "Torrent titles shown inside notifications",
        "info",
      );
    },
    [showToast],
  );

  const handleSaveSchedule = useCallback(
    async (patch: AutomationSchedulePatch) => {
      if (!transport.updateAutomationSchedule) return;
      try {
        const updated = await transport.updateAutomationSchedule(patch);
        setScheduleInfo(updated);
        if (updated.normal_limits) {
          setSettingsStore((prev) => {
            const next = cloneSettings(prev.committed);
            next.maxDownloadKiBps = updated.normal_limits.download_kib_s;
            next.maxUploadKiBps = updated.normal_limits.upload_kib_s;
            next.altSpeedScheduleEnabled = updated.enabled;
            return createSettingsStoreState(next);
          });
        }
        showToast(
          updated.alt_active_now
            ? `Alt-Speed active (${updated.effective_limits.download_kib_s} KB/s down)`
            : "Bandwidth settings saved",
          "success",
        );
      } catch (err) {
        setActionError(err instanceof Error ? err.message : "Failed to update speed schedule");
        throw err;
      }
    },
    [transport, showToast],
  );

  const handleToggleAltSpeed = useCallback(async () => {
    try {
      await handleSaveSchedule({ toggle_manual_override: true });
    } catch {
      // Error surfaced via actionError.
    }
  }, [handleSaveSchedule]);

  const handleBulkPauseOrResume = useCallback(
    async (pause: boolean) => {
      const targets = [...deltaState.byId.values()].filter((t) =>
        pause ? !t.paused : t.paused,
      );
      if (targets.length === 0) {
        showToast(pause ? "No active torrents to pause" : "No paused torrents to resume", "info");
        return;
      }
      try {
        await Promise.all(
          targets.map((t) =>
            pause ? transport.pauseTorrent(t.id) : transport.resumeTorrent(t.id),
          ),
        );
        showToast(
          pause
            ? `Paused ${targets.length} torrent${targets.length === 1 ? "" : "s"}`
            : `Resumed ${targets.length} torrent${targets.length === 1 ? "" : "s"}`,
          "success",
        );
        if (serverPaged) await refreshServerPage();
      } catch (err) {
        setActionError(err instanceof Error ? err.message : "Bulk operation failed");
      }
    },
    [deltaState.byId, transport, serverPaged, refreshServerPage, showToast],
  );

  const handleExportDiagnostics = useCallback(async () => {
    if (!transport.getDiagnostics) return;
    try {
      const bundle = await transport.getDiagnostics();
      const jsonText = JSON.stringify(bundle, null, 2);
      if (
        typeof window !== "undefined" &&
        typeof document !== "undefined" &&
        typeof URL !== "undefined" &&
        typeof URL.createObjectURL === "function"
      ) {
        const blob = new Blob([jsonText], { type: "application/json" });
        const href = URL.createObjectURL(blob);
        const link = document.createElement("a");
        link.href = href;
        link.download = "diskrete-diagnostics-redacted.json";
        document.body.appendChild(link);
        link.click();
        link.remove();
        URL.revokeObjectURL(href);
      }
      showToast("Redacted diagnostics exported", "success");
    } catch (err) {
      setActionError(err instanceof Error ? err.message : "Diagnostics export failed");
    }
  }, [transport, showToast]);

  useEffect(() => {
    if (!sessionCtx.authenticated || typeof window === "undefined") return;
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && !e.shiftKey && !e.altKey && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setCommandPaletteOpen((prev) => !prev);
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [sessionCtx.authenticated]);

  const commandPaletteActions = useMemo<CommandPaletteAction[]>(() => {
    const list: CommandPaletteAction[] = [
      {
        id: "nav-downloads",
        label: "Go to Downloads",
        description: "Switch to the main torrent queue view",
        group: "Navigation",
        onSelect: () => setActiveView("torrents"),
      },
      {
        id: "nav-settings",
        label: "Open Settings",
        description: "Configure privacy, speed schedule, and appearance",
        group: "Navigation",
        onSelect: () => setActiveView("settings"),
      },
    ];
    if (capabilities.canAddTorrent) {
      list.push({
        id: "add-torrent",
        label: "Add Torrent or Magnet",
        description: "Open the Add Torrent sheet",
        group: "Actions",
        onSelect: () => setAddSheetOpen(true),
      });
    }
    if (capabilities.canCreateTorrent && transport.createTorrent) {
      list.push({
        id: "create-torrent",
        label: "Create Torrent",
        description: "Build a v1, v2, or hybrid .torrent file",
        keywords: "create make publish torrent seed",
        group: "Actions",
        onSelect: () => setCreateModalOpen(true),
      });
    }
    if (transport.getTrackerSummary || transport.batchEditTrackers) {
      list.push({
        id: "manage-trackers",
        label: "Tracker & Passkey Manager",
        description: "Inspect tracker domains, run dry-run batch edits, or configure per-domain caps",
        keywords: "tracker passkey domain unregistered batch policy",
        group: "Actions",
        onSelect: () => setTrackerModalOpen(true),
      });
    }
    if (
      capabilities.canAddTorrent &&
      capabilities.canManageAdminSettings &&
      transport.pickImportSource &&
      transport.previewMigration &&
      transport.executeMigration
    ) {
      list.push({
        id: "client-migration",
        label: "Import from qBittorrent / Transmission",
        description: "Zero-rehash migration wizard with dry-run preview and path remapping",
        keywords: "migrate import qbittorrent transmission fastresume",
        group: "Actions",
        onSelect: () => setMigrationOpen(true),
      });
    }
    if (capabilities.canManageLifecycle && transport.scanOrphans) {
      list.push({
        id: "orphan-sweeper",
        label: "Orphan File Sweeper",
        description: "Scan approved download folders and staging for unowned orphan files",
        keywords: "orphan sweep quarantine cleanup disk space lifecycle",
        group: "Actions",
        onSelect: () => setOrphanModalOpen(true),
      });
    }
    if (capabilities.canControlTorrents) {
      list.push(
        {
          id: "pause-all",
          label: "Pause All Active Downloads",
          description: "Pause every running download and seed",
          group: "Actions",
          onSelect: () => void handleBulkPauseOrResume(true),
        },
        {
          id: "resume-all",
          label: "Resume All Paused Downloads",
          description: "Start all currently paused torrents",
          group: "Actions",
          onSelect: () => void handleBulkPauseOrResume(false),
        },
      );
    }
    if (capabilities.canManageAdminSettings && transport.updateAutomationSchedule) {
      list.push(
        {
          id: "toggle-alt-speed",
          label: scheduleInfo?.alt_active_now ? "Turn Off Alt-Speed" : "Turn On Alt-Speed",
          description: "Toggle quieter alternate bandwidth ceiling",
          group: "Speed",
          onSelect: () => void handleToggleAltSpeed(),
        },
        {
          id: "speed-unlimited",
          label: "Speed Preset: Unlimited",
          description: "Remove download and upload bandwidth caps",
          group: "Speed",
          onSelect: () =>
            void handleSaveSchedule({
              manual_override: false,
              normal_limits: { download_kib_s: 0, upload_kib_s: 0 },
            }).catch(() => undefined),
        },
        {
          id: "speed-balanced",
          label: "Speed Preset: Balanced (5 / 1 MiB/s)",
          description: "Cap downloads at 5 MiB/s and uploads at 1 MiB/s",
          group: "Speed",
          onSelect: () =>
            void handleSaveSchedule({
              manual_override: false,
              normal_limits: { download_kib_s: 5120, upload_kib_s: 1024 },
            }).catch(() => undefined),
        },
      );
    }
    if (capabilities.canReadStatus) {
      list.push({
        id: "leak-self-test",
        label: "Run Leak Self-Test",
        description: "Verify live VPN/proxy compartment, DNS, and sandbox confinement",
        group: "Privacy & Diagnostics",
        onSelect: () => setLeakModalOpen(true),
      });
    }
    if (capabilities.canManageAdminSettings && transport.getDebugLogs) {
      list.push({
        id: "debug-logs",
        label: "Debug Mode & Live Logs",
        description: "Toggle live redacted engine transfer trace and inspect recent logs",
        keywords: "debug log trace peer tracker transfer throughput",
        group: "Privacy & Diagnostics",
        onSelect: () => setDebugLogsOpen(true),
      });
    }
    if (capabilities.canManageAdminSettings && transport.getDiagnostics) {
      list.push({
        id: "export-diagnostics",
        label: "Export Redacted Diagnostics",
        description: "Save redacted session and log diagnostics JSON locally",
        group: "Privacy & Diagnostics",
        onSelect: () => void handleExportDiagnostics(),
      });
    }
    return list;
  }, [
    capabilities,
    transport.updateAutomationSchedule,
    transport.getDiagnostics,
    transport.pickImportSource,
    transport.previewMigration,
    transport.executeMigration,
    transport.scanOrphans,
    scheduleInfo?.alt_active_now,
    handleBulkPauseOrResume,
    handleToggleAltSpeed,
    handleSaveSchedule,
    handleExportDiagnostics,
  ]);

  const handleShutdownDaemon = useCallback(async () => {
    if (!capabilities.canShutdownDaemon) return;
    await transport.shutdownDaemon();
    setSettingsStatusMsg("Stopping background service...");
  }, [transport, capabilities.canShutdownDaemon]);

  const handleOpenUpdatesSettings = useCallback(() => {
    setSettingsTabRequest((prev) => ({ tab: "updates", nonce: (prev?.nonce ?? 0) + 1 }));
    setActiveView("settings");
  }, []);

  const handleSidebarRestartToUpdate = useCallback(async () => {
    const bridge = typeof window !== "undefined" ? window.__BT_DESKTOP_BRIDGE__ : undefined;
    if (!bridge?.installVerifiedUpdate || restartingForUpdate) {
      return;
    }
    setRestartingForUpdate(true);
    try {
      await bridge.installVerifiedUpdate();
    } catch (err) {
      const msg = err instanceof Error ? err.message : "Failed to apply verified update";
      showToast(msg, "warn");
      setRestartingForUpdate(false);
    }
  }, [restartingForUpdate, showToast]);

  const updateCandidate = updateSnapshot?.candidate ?? null;
  const updateDownloaded = updateSnapshot?.downloaded ?? null;
  const canSidebarRestartUpdate = Boolean(
    updateCandidate?.is_newer_than_current &&
      updateCandidate.signature_verified &&
      updateDownloaded?.verified &&
      updateDownloaded.version === updateCandidate.version &&
      canInstallUpdateInPlace(
        updateSnapshot,
        updateDownloaded.filename,
        sessionCtx.canApplyInPlaceUpdate,
      ),
  );
  const canSidebarShowAvailable = Boolean(
    !canSidebarRestartUpdate &&
      updateCandidate?.is_newer_than_current &&
      updateCandidate.signature_verified &&
      updateSnapshot?.install_method === "standalone",
  );

  const handleFilterChange = useCallback((nextFilter: typeof filter) => {
    setFilter(nextFilter);
    setOffset(0);
  }, []);

  const handleSearchChange = useCallback((nextSearch: string) => {
    setSearch(nextSearch);
    setOffset(0);
  }, []);

  const handleDescToggle = useCallback(() => {
    setDesc((d) => !d);
  }, []);

  const handleServerPagedToggle = useCallback((en: boolean) => {
    setServerPaged(en);
    setOffset(0);
  }, []);

  const handlePauseAction = useCallback(
    (id: number) => {
      void handlePause(id);
    },
    [handlePause],
  );

  const handleResumeAction = useCallback(
    (id: number) => {
      void handleResume(id);
    },
    [handleResume],
  );

  const handleRecheckAction = useCallback(
    (id: number) => {
      void handleRecheck(id);
    },
    [handleRecheck],
  );

  const handleRemoveAction = useCallback(
    (id: number, del: boolean) => {
      void handleRemove(id, del);
    },
    [handleRemove],
  );

  const handleOpenAddTorrent = useCallback(() => {
    setAddSheetOpen(true);
  }, []);

  const { totalDownloadRateBps, totalUploadRateBps } = useMemo(() => {
    let dl = 0;
    let ul = 0;
    for (const t of deltaState.byId.values()) {
      dl += downloadRatesById.get(t.id) ?? t.download_rate_bps ?? 0;
      ul += uploadRatesById.get(t.id) ?? t.upload_rate_bps ?? 0;
    }
    return { totalDownloadRateBps: dl, totalUploadRateBps: ul };
  }, [deltaState.byId, downloadRatesById, uploadRatesById]);

  const activeDownloadCapBps = useMemo(() => {
    const effKib = scheduleInfo?.effective_limits?.download_kib_s;
    const kib = typeof effKib === "number" ? effKib : settingsStore.committed.maxDownloadKiBps;
    return kib > 0 ? kib * 1024 : 0;
  }, [scheduleInfo?.effective_limits?.download_kib_s, settingsStore.committed.maxDownloadKiBps]);

  const activeUploadCapBps = useMemo(() => {
    const effKib = scheduleInfo?.effective_limits?.upload_kib_s;
    const kib = typeof effKib === "number" ? effKib : settingsStore.committed.maxUploadKiBps;
    return kib > 0 ? kib * 1024 : 0;
  }, [scheduleInfo?.effective_limits?.upload_kib_s, settingsStore.committed.maxUploadKiBps]);

  const ledgerFooterSummary = useMemo(() => {
    const ph = statusInfo?.privacy_health;
    if (ph?.compartment_mode === "vpn_interface") {
      return `Protected via ${ph.bound_interface || settingsStore.committed.vpnInterfaceName || "VPN"}`;
    }
    if (ph?.compartment_mode === "socks5_proxy") {
      return `Routed via proxy (${settingsStore.committed.socks5Host}:${settingsStore.committed.socks5Port})`;
    }
    if (ph?.compartment_mode === "clearnet") {
      return "Direct connection (no VPN)";
    }
    return "Diskrete session active";
  }, [statusInfo?.privacy_health, settingsStore.committed]);

  const handleCloseInspector = useCallback(() => {
    setSelectedTorrentId(null);
  }, []);

  const isGroupedDisplay =
    !isMobileLayout &&
    uiPrefs.density === "compact" &&
    filter === "all" &&
    !serverPaged &&
    visibleTorrents.length > 0;
  const keyboardOrderedTorrents = useMemo(
    () => orderTorrentsForDisplay(visibleTorrents, isGroupedDisplay, collapsedGroups),
    [visibleTorrents, isGroupedDisplay, collapsedGroups],
  );

  useEffect(() => {
    if (!sessionCtx.authenticated || activeView !== "torrents" || typeof window === "undefined") {
      return;
    }
    const hasOpenModal =
      wizardOpen ||
      leakModalOpen ||
      pairingModalOpen ||
      createModalOpen ||
      trackerModalOpen ||
      orphanModalOpen ||
      clusterDeleteTarget !== null ||
      addSheetOpen ||
      commandPaletteOpen ||
      migrationOpen ||
      sessionMenuOpen;
    if (hasOpenModal) return;

    const onKeyDown = (e: KeyboardEvent) => {
      if (e.altKey || e.ctrlKey || e.metaKey) return;
      if (typeof document !== "undefined" && document.querySelector("dialog[open]")) return;
      if (
        typeof document !== "undefined" &&
        document.querySelector('[data-floating-popover-open="true"]')
      ) {
        return;
      }
      const target = e.target;
      if (target instanceof Element) {
        if (
          target.tagName === "INPUT" ||
          target.tagName === "TEXTAREA" ||
          target.tagName === "SELECT" ||
          (target instanceof HTMLElement && target.isContentEditable) ||
          target.closest('[role="menu"]') ||
          target.closest(".inspector-panel")
        ) {
          if (e.key === "Escape" && target.closest(".inspector-panel") && !target.closest('[role="menu"]')) {
            if (selectedTorrentId !== null) {
              e.preventDefault();
              setSelectedTorrentId(null);
            }
          }
          return;
        }
      }

      if (e.key === "Escape" && selectedTorrentId !== null) {
        e.preventDefault();
        setSelectedTorrentId(null);
        return;
      }

      if ((e.key === "ArrowDown" || e.key === "ArrowUp") && keyboardOrderedTorrents.length > 0) {
        e.preventDefault();
        const curIdx =
          selectedTorrentId !== null
            ? keyboardOrderedTorrents.findIndex((t) => t.id === selectedTorrentId)
            : -1;
        let nextIdx = 0;
        if (e.key === "ArrowDown") {
          nextIdx = curIdx < 0 ? 0 : Math.min(keyboardOrderedTorrents.length - 1, curIdx + 1);
        } else {
          nextIdx = curIdx < 0 ? keyboardOrderedTorrents.length - 1 : Math.max(0, curIdx - 1);
        }
        const nextItem = keyboardOrderedTorrents[nextIdx];
        if (nextItem) {
          setSelectedTorrentId(nextItem.id);
        }
      }
    };

    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [
    sessionCtx.authenticated,
    activeView,
    wizardOpen,
    leakModalOpen,
    pairingModalOpen,
    createModalOpen,
    trackerModalOpen,
    orphanModalOpen,
    clusterDeleteTarget,
    addSheetOpen,
    commandPaletteOpen,
    migrationOpen,
    sessionMenuOpen,
    selectedTorrentId,
    keyboardOrderedTorrents,
  ]);

  if (!sessionCtx.authenticated) {
    return (
      <PairIntakeScreen
        transport={transport}
        initialLocationHref={initialLocationHref}
        theme={uiPrefs.theme}
        accent={uiPrefs.accent}
        onAuthenticated={handleAuthenticated}
      />
    );
  }

  return (
    <div
      className={`app-shell ${isMobileLayout ? "is-mobile" : ""}`}
      data-testid="app-shell"
      data-theme={uiPrefs.theme}
      data-accent={uiPrefs.accent}
      data-density={uiPrefs.density}
      data-progress-display={uiPrefs.progressDisplay}
    >
      <a href="#main-content" className="skip-link">
        Skip to main content
      </a>
      {!isCompactSidebar ? (
        <>
          <header className="workspace-topbar top-capsule" aria-label="Workspace navigation and controls">
            <div className="topbar-capsule-left">
              <button
                type="button"
                className="sb-brand-btn"
                data-testid="brand-logo-btn"
                aria-label="Diskrete"
                onClick={() => {
                  setActiveView("torrents");
                  triggerBrandAnimation();
                }}
                onMouseEnter={triggerBrandAnimation}
                onFocus={triggerBrandAnimation}
              >
                <BrandWordmark animating={isBrandAnimating} tailClassName="brand-wordmark-tail" />
              </button>

              <nav className="capsule-nav-group" aria-label="Primary views">
                <button
                  type="button"
                  className={`capsule-nav-pill ${activeView === "torrents" ? "is-active" : ""}`}
                  aria-current={activeView === "torrents" ? "page" : undefined}
                  onClick={() => setActiveView("torrents")}
                >
                  Downloads
                </button>
                <button
                  type="button"
                  className={`capsule-nav-pill ${activeView === "settings" ? "is-active" : ""}`}
                  aria-label="Settings"
                  aria-current={activeView === "settings" ? "page" : undefined}
                  onClick={() => setActiveView("settings")}
                >
                  <span>Settings</span>
                  {settingsStore.dirtyKeys.length > 0 && (
                    <span className="nav-dot" aria-label="Unsaved settings changes" />
                  )}
                </button>
              </nav>
            </div>

            {activeView === "torrents" ? (
              <search className="topbar-search-wrap" aria-label="Filter and search downloads">
                <input
                  type="search"
                  className="input-search topbar-search-input"
                  aria-label="Search torrents by name or hash"
                  placeholder="Search downloads..."
                  value={search}
                  onChange={(e) => handleSearchChange(e.target.value)}
                />
                <button
                  type="button"
                  className="topbar-search-kbd-btn"
                  onClick={() => setCommandPaletteOpen(true)}
                  data-testid="open-command-palette-btn"
                  aria-label="Open Command Palette (Ctrl+K)"
                  title="Open Command Palette (Ctrl+K)"
                >
                  <kbd className="topbar-kbd">Ctrl+K</kbd>
                </button>
              </search>
            ) : (
              <search className="topbar-search-wrap" aria-label="Search settings">
                <input
                  type="search"
                  className="input-search topbar-search-input"
                  data-testid="settings-topbar-search"
                  aria-label="Search All Settings"
                  placeholder="Search settings..."
                  value={settingsSearch}
                  onChange={(e) => setSettingsSearch(e.target.value)}
                />
                <button
                  type="button"
                  className="topbar-search-kbd-btn"
                  onClick={() => setCommandPaletteOpen(true)}
                  data-testid="open-command-palette-btn"
                  aria-label="Open Command Palette (Ctrl+K)"
                  title="Open Command Palette (Ctrl+K)"
                >
                  <kbd className="topbar-kbd">Ctrl+K</kbd>
                </button>
              </search>
            )}

            <div className="topbar-right-cluster">
              {activeView === "settings" && (totalDownloadRateBps > 0 || totalUploadRateBps > 0) && (
                <button
                  type="button"
                  className="topbar-action-pill topbar-live-speed-pill tabular-nums"
                  onClick={() => setActiveView("torrents")}
                  title="Active transfers: return to Downloads"
                >
                  {totalDownloadRateBps > 0
                    ? `↓ ${formatSpeed(totalDownloadRateBps)}`
                    : `↑ ${formatSpeed(totalUploadRateBps)}`}
                </button>
              )}

              {capabilities.canManageAdminSettings &&
                transport.updateAutomationSchedule &&
                Boolean(scheduleInfo?.alt_active_now) && (
                  <button
                    type="button"
                    className="topbar-action-pill is-alt-active"
                    onClick={() => void handleToggleAltSpeed()}
                    data-testid="topbar-alt-speed-btn"
                    title="Alt-Speed limits active: click to disable"
                  >
                    Alt-Speed On
                  </button>
                )}

              {capabilities.canAddTorrent && (
                <button
                  type="button"
                  className="btn-primary capsule-add-cta"
                  onClick={() => setAddSheetOpen(true)}
                  data-testid="open-add-torrent-btn"
                >
                  + Add Torrent
                </button>
              )}

              {transport.mode === "https" && (
                <div className="session-menu-wrap" ref={sessionMenuRef}>
                  <button
                    type="button"
                    className="session-menu-trigger"
                    data-testid="top-session-menu-btn"
                    aria-label="Session menu"
                    aria-haspopup="menu"
                    aria-expanded={sessionMenuOpen}
                    title="Session & Sign Out"
                    onClick={() => setSessionMenuOpen((o) => !o)}
                  >
                    <svg viewBox="0 0 24 24" width="15" height="15" fill="none" aria-hidden="true">
                      <circle cx="12" cy="8.5" r="3.5" stroke="currentColor" strokeWidth="1.75" />
                      <path
                        d="M5.5 19.5c1.3-3 3.7-4.5 6.5-4.5s5.2 1.5 6.5 4.5"
                        stroke="currentColor"
                        strokeWidth="1.75"
                        strokeLinecap="round"
                      />
                    </svg>
                  </button>
                  {sessionMenuOpen && (
                    <div
                      className="session-menu-popover"
                      role="menu"
                      aria-label="Session options"
                      data-testid="session-menu-popover"
                    >
                      <div className="session-menu-meta">
                        <span className="session-menu-meta-title">Remote Session</span>
                        <span className="session-menu-meta-sub">{sessionCtx.scope} access</span>
                      </div>
                      <button
                        type="button"
                        role="menuitem"
                        className="session-menu-signout"
                        onClick={() => {
                          setSessionMenuOpen(false);
                          handleSignOut();
                        }}
                      >
                        <svg viewBox="0 0 24 24" width="14" height="14" fill="none" aria-hidden="true">
                          <path
                            d="M10 4.5H6.5a2 2 0 0 0-2 2v11a2 2 0 0 0 2 2H10M15.5 16.5L20 12l-4.5-4.5M9.5 12h10"
                            stroke="currentColor"
                            strokeWidth="1.8"
                            strokeLinecap="round"
                            strokeLinejoin="round"
                          />
                        </svg>
                        <span>Sign Out</span>
                      </button>
                    </div>
                  )}
                </div>
              )}
            </div>
          </header>

          <div className={`workspace-body ${activeView === "settings" ? "is-settings-mode" : ""}`}>
            {activeView !== "settings" && (
            <aside className="workspace-sidebar instrument-rail" aria-label="Workspace navigation">
              <SwarmTelemetryCard
                downloadBps={totalDownloadRateBps}
                uploadBps={totalUploadRateBps}
                totalDownloadedBytes={deltaState.stats.total_downloaded}
                totalUploadedBytes={deltaState.stats.total_uploaded}
                connectedPeers={deltaState.stats.connected_peers}
                downloadCapBps={activeDownloadCapBps}
                uploadCapBps={activeUploadCapBps}
                altSpeedActive={Boolean(scheduleInfo?.alt_active_now)}
                wsState={wsState}
              />

              <nav className="sb-queue-nav rail-queue-card glass-card" aria-label="Queue filters">
                <h2 className="sb-eyebrow">Queue</h2>
                <div className="sb-filters">
                  {QUEUE_FILTERS.filter(
                    (item) =>
                      item.value !== "unregistered" ||
                      queueCounts.unregistered > 0 ||
                      filter === "unregistered",
                  ).map((item) => {
                    const isCurrent = activeView === "torrents" && filter === item.value;
                    return (
                      <button
                        key={item.value}
                        type="button"
                        className={`sb-item ${isCurrent ? "is-active" : ""}`}
                        data-testid={`sidebar-filter-${item.value}`}
                        aria-pressed={isCurrent}
                        aria-current={isCurrent ? "page" : undefined}
                        onClick={() => {
                          handleFilterChange(item.value);
                          setActiveView("torrents");
                        }}
                      >
                        <span className="sb-item-left">
                          <span className="sb-item-dot" aria-hidden="true" />
                          <span>{item.label}</span>
                        </span>
                        <span className="sb-count">{queueCounts[item.value]}</span>
                      </button>
                    );
                  })}
                </div>
              </nav>

              <PrivacyStatusPill
                layout="sidebar"
                settings={settingsStore.committed}
                wsState={wsState}
                transportMode={sessionCtx.isLocalIpc ? "ipc" : "https"}
                scope={sessionCtx.scope}
                privacyHealth={statusInfo?.privacy_health ?? null}
                privacyHealthStale={privacyHealthStale}
                onOpenWizard={() => setWizardOpen(true)}
              />

              {canSidebarRestartUpdate && updateDownloaded && (
                <button
                  type="button"
                  className="sb-update-btn is-ready"
                  disabled={restartingForUpdate}
                  onClick={() => void handleSidebarRestartToUpdate()}
                  data-testid="sidebar-restart-update-btn"
                >
                  <svg viewBox="0 0 24 24" width="14" height="14" fill="none" aria-hidden="true">
                    <path
                      d="M21 12a9 9 0 1 1-2.64-6.36M21 4v6h-6"
                      stroke="currentColor"
                      strokeWidth="1.9"
                      strokeLinecap="round"
                      strokeLinejoin="round"
                    />
                  </svg>
                  <span>
                    {restartingForUpdate
                      ? "Restarting..."
                      : `Restart to update (${updateDownloaded.version})`}
                  </span>
                </button>
              )}

              {canSidebarShowAvailable && updateCandidate && (
                <button
                  type="button"
                  className="sb-update-btn"
                  onClick={handleOpenUpdatesSettings}
                  data-testid="sidebar-update-available-btn"
                >
                  <span>Update {updateCandidate.version} available</span>
                </button>
              )}
            </aside>
            )}

            <div className="workspace-main">
              <main
                id="main-content"
                tabIndex={-1}
                className={`app-main ${activeView === "settings" ? "is-settings-view" : ""}`}
              >
                {activeView === "torrents" ? (
                  <div
                    className={`workspace-split ${selectedTorrent ? "has-inspector" : "no-inspector"}`}
                  >
                    <TorrentTable
                      torrents={visibleTorrents}
                      totalCount={deltaState.stats.total_torrents}
                      downloadRatesById={downloadRatesById}
                      uploadRatesById={uploadRatesById}
                      selectedTorrentId={selectedTorrentId}
                      filter={filter}
                      search={search}
                      sort={sort}
                      desc={desc}
                      serverPaged={serverPaged}
                      offset={offset}
                      limit={limit}
                      serverTotalMatching={serverPage?.total_matching}
                      capabilities={capabilities}
                      isMobileLayout={isMobileLayout}
                      hidePrimaryToolbar={true}
                      density={uiPrefs.density}
                      progressDisplay={uiPrefs.progressDisplay}
                      compactColumnWidths={uiPrefs.compactColumnWidths}
                      hiddenCompactColumns={uiPrefs.hiddenCompactColumns}
                      onUpdateColumnWidth={handleUpdateColumnWidth}
                      onToggleColumnVisibility={handleToggleColumnVisibility}
                      onResetColumns={handleResetColumns}
                      onFilterChange={handleFilterChange}
                      onSearchChange={handleSearchChange}
                      onSortChange={setSort}
                      onDescToggle={handleDescToggle}
                      onServerPagedToggle={handleServerPagedToggle}
                      onOffsetChange={setOffset}
                      onSelectTorrent={setSelectedTorrentId}
                      onPauseTorrent={handlePauseAction}
                      onResumeTorrent={handleResumeAction}
                      onRecheckTorrent={handleRecheckAction}
                      onRemoveTorrent={handleRemoveAction}
                      onNotify={showToast}
                      onOpenAddTorrent={handleOpenAddTorrent}
                      collapsedGroups={collapsedGroups}
                      onToggleGroup={handleToggleGroup}
                      ledgerTitle="Downloads"
                      onOpenCreateTorrent={
                        capabilities.canCreateTorrent && transport.createTorrent
                          ? () => setCreateModalOpen(true)
                          : undefined
                      }
                      onOpenTrackerManager={
                        capabilities.canManageTrackers
                          ? () => setTrackerModalOpen(true)
                          : undefined
                      }
                      altSpeedActive={Boolean(scheduleInfo?.alt_active_now)}
                      onToggleAltSpeed={
                        capabilities.canManageAdminSettings && transport.updateAutomationSchedule
                          ? () => void handleToggleAltSpeed()
                          : undefined
                      }
                    />

                    {selectedTorrent && (
                      <InspectorPanel
                        torrent={selectedTorrent}
                        downloadRateBps={downloadRatesById.get(selectedTorrent.id)}
                        uploadRateBps={uploadRatesById.get(selectedTorrent.id)}
                        transport={transport}
                        capabilities={capabilities}
                        localScannerName={localScanner?.engine_name ?? null}
                        stagingDir={settingsStore.committed.stagingDir}
                        approvedSaveRoots={approvedSaveRoots}
                        onApprovedRootAuthorized={handleApprovedRootAuthorized}
                        heightPx={uiPrefs.inspectorHeightPx ?? DEFAULT_INSPECTOR_HEIGHT_PX}
                        onResizeHeight={handleUpdateInspectorHeight}
                        onClusterRelocated={serverPaged ? () => void refreshServerPage() : undefined}
                        onPause={handlePauseAction}
                        onResume={handleResumeAction}
                        onRecheck={handleRecheckAction}
                        onRemove={handleRemoveAction}
                        onSelectTorrentFiles={handleSelectTorrentFiles}
                        onReleaseQuarantine={handleReleaseQuarantine}
                        onNotify={showToast}
                        onClose={handleCloseInspector}
                      />
                    )}
                  </div>
                ) : (
                  <SettingsView
                    store={settingsStore}
                    transport={transport}
                    capabilities={capabilities}
                    sessionScope={sessionCtx.scope}
                    detectedInterfaces={detectedInterfaces}
                    localScanner={localScanner}
                    lastLeakReport={lastLeakReport}
                    scheduleInfo={scheduleInfo}
                    uiPrefs={uiPrefs}
                    onUpdateTheme={handleUpdateTheme}
                    onUpdateAccent={handleUpdateAccent}
                    onUpdateDensity={handleUpdateDensity}
                    onUpdateProgressDisplay={handleUpdateProgressDisplay}
                    onUpdateCloseToTray={handleUpdateCloseToTray}
                    onUpdateNotifyOnComplete={handleUpdateNotifyOnComplete}
                    onUpdateMaskNotifications={handleUpdateMaskNotifications}
                    onSaveSchedule={handleSaveSchedule}
                    onExportDiagnostics={handleExportDiagnostics}
                    onRefreshInterfaces={refreshAdminNetwork}
                    onApprovedRootAuthorized={handleApprovedRootAuthorized}
                    onApprovedRootsReplaced={handleApprovedRootsReplaced}
                    onUpdateField={handleUpdateSettingField}
                    onCancel={handleCancelSettings}
                    onApply={handleApplySettings}
                    onOpenPhonePairing={() => setPairingModalOpen(true)}
                    onOpenLeakSelfTest={() => setLeakModalOpen(true)}
                    onOpenDebugLogs={
                      capabilities.canManageAdminSettings && transport.getDebugLogs
                        ? () => setDebugLogsOpen(true)
                        : undefined
                    }
                    debugModeEnabled={debugModeEnabled}
                    onOpenMigration={
                      capabilities.canAddTorrent &&
                      capabilities.canManageAdminSettings &&
                      transport.pickImportSource &&
                      transport.previewMigration &&
                      transport.executeMigration
                        ? () => setMigrationOpen(true)
                        : undefined
                    }
                    onOpenOrphanSweeper={
                      capabilities.canManageLifecycle && transport.scanOrphans
                        ? () => setOrphanModalOpen(true)
                        : undefined
                    }
                    onShutdownDaemon={handleShutdownDaemon}
                    onNotify={showToast}
                    applying={applyingSettings}
                    statusMessage={settingsStatusMsg}
                    errorMessages={settingsErrors}
                    externalSearchQuery={settingsSearch}
                    onExternalSearchChange={setSettingsSearch}
                    canApplyInPlaceUpdate={sessionCtx.canApplyInPlaceUpdate}
                    onUpdateSnapshotChange={setUpdateSnapshot}
                    requestedTab={settingsTabRequest}
                  />
                )}
              </main>

              {activeView === "torrents" && (
                <footer
                  className="workspace-status-strip"
                  aria-label="Session summary"
                  data-testid="workspace-status-strip"
                >
                  <span>{ledgerFooterSummary}</span>
                  <span className="workspace-status-hint">
                    {selectedTorrent
                      ? "↑/↓ Switch torrent · Esc Close inspector · Ctrl+K Commands"
                      : "Press Ctrl+K for commands"}
                  </span>
                </footer>
              )}
            </div>
          </div>
        </>
      ) : (
        <>
          <aside className="dock-rail" aria-label="Workspace navigation">
            <div className="dock-brand">
              <button
                type="button"
                className="dock-brand-pill"
                data-testid="brand-logo-btn"
                aria-label="Diskrete"
                onClick={() => {
                  setActiveView("torrents");
                  triggerBrandAnimation();
                }}
                onMouseEnter={triggerBrandAnimation}
                onFocus={triggerBrandAnimation}
              >
                <BrandWordmark animating={isBrandAnimating} tailClassName="brand-wordmark-tail" />
              </button>
            </div>

            <nav className="dock-nav" aria-label="Primary views">
              <button
                type="button"
                className={`dock-circle-btn ${activeView === "torrents" ? "is-active" : ""}`}
                aria-label={`Torrents (${deltaState.stats.total_torrents})`}
                title="Downloads"
                aria-current={activeView === "torrents" ? "page" : undefined}
                onClick={() => setActiveView("torrents")}
              >
                <svg viewBox="0 0 24 24" width="18" height="18" fill="none" aria-hidden="true">
                  <path
                    d="M12 4.5v10m0 0l-3.75-3.75M12 14.5l3.75-3.75"
                    stroke="currentColor"
                    strokeWidth="1.9"
                    strokeLinecap="round"
                    strokeLinejoin="round"
                  />
                  <path
                    d="M5 15.5v2.25A1.75 1.75 0 0 0 6.75 19.5h10.5A1.75 1.75 0 0 0 19 17.75V15.5"
                    stroke="currentColor"
                    strokeWidth="1.9"
                    strokeLinecap="round"
                    strokeLinejoin="round"
                  />
                </svg>
                <span className="dock-badge" aria-hidden="true">
                  {deltaState.stats.total_torrents}
                </span>
              </button>

              <button
                type="button"
                className={`dock-circle-btn ${activeView === "settings" ? "is-active" : ""}`}
                aria-label="Settings"
                title="Settings"
                aria-current={activeView === "settings" ? "page" : undefined}
                onClick={() => setActiveView("settings")}
              >
                <svg viewBox="0 0 24 24" width="18" height="18" fill="none" aria-hidden="true">
                  <path
                    d="M10.325 4.317c.426-1.756 2.924-1.756 3.35 0a1.724 1.724 0 0 0 2.573 1.066c1.543-.94 3.31.826 2.37 2.37a1.724 1.724 0 0 0 1.065 2.572c1.756.426 1.756 2.924 0 3.35a1.724 1.724 0 0 0-1.066 2.573c.94 1.543-.826 3.31-2.37 2.37a1.724 1.724 0 0 0-2.572 1.065c-.426 1.756-2.924 1.756-3.35 0a1.724 1.724 0 0 0-2.573-1.066c-1.543.94-3.31-.826-2.37-2.37a1.724 1.724 0 0 0-1.065-2.572c-1.756-.426-1.756-2.924 0-3.35a1.724 1.724 0 0 0 1.066-2.573c-.94-1.543.826-3.31 2.37-2.37.996.608 2.296.07 2.572-1.065z"
                    stroke="currentColor"
                    strokeWidth="1.75"
                    strokeLinecap="round"
                    strokeLinejoin="round"
                  />
                  <circle cx="12" cy="12" r="2.8" stroke="currentColor" strokeWidth="1.75" />
                </svg>
                {settingsStore.dirtyKeys.length > 0 && (
                  <span className="nav-dot" aria-label="Unsaved settings changes" />
                )}
              </button>
            </nav>

            {transport.mode === "https" && (
              <div className="dock-bottom-actions">
                <button
                  type="button"
                  className="dock-circle-btn dock-signout-btn"
                  aria-label="Sign Out"
                  title="Sign Out"
                  onClick={handleSignOut}
                >
                  <svg viewBox="0 0 24 24" width="17" height="17" fill="none" aria-hidden="true">
                    <path
                      d="M10 4.5H6.5a2 2 0 0 0-2 2v11a2 2 0 0 0 2 2H10M15.5 16.5L20 12l-4.5-4.5M9.5 12h10"
                      stroke="currentColor"
                      strokeWidth="1.8"
                      strokeLinecap="round"
                      strokeLinejoin="round"
                    />
                  </svg>
                </button>
              </div>
            )}
          </aside>

          <div className="workspace-main">
            <header className="workspace-topbar" aria-label="Session telemetry">
              <div className="topbar-left-cluster">
                <div className="topbar-heading">
                  <h1>{activeView === "torrents" ? "Downloads" : "Settings"}</h1>
                </div>
              </div>

              <div className="topbar-right-cluster">
                {capabilities.canManageAdminSettings && transport.updateAutomationSchedule && (
                  <button
                    type="button"
                    className={`topbar-action-pill ${scheduleInfo?.alt_active_now ? "is-alt-active" : ""}`}
                    onClick={() => void handleToggleAltSpeed()}
                    data-testid="topbar-alt-speed-btn"
                    title="Toggle Alternate Speed limits"
                  >
                    {scheduleInfo?.alt_active_now ? "Alt-Speed On" : "Alt-Speed"}
                  </button>
                )}

                <button
                  type="button"
                  className="topbar-action-pill"
                  onClick={() => setCommandPaletteOpen(true)}
                  data-testid="open-command-palette-btn"
                  title="Open Command Palette (Ctrl+K)"
                >
                  Commands <kbd className="topbar-kbd">Ctrl+K</kbd>
                </button>

                <div className="telemetry-pills">
                  <span className="telemetry-pill">
                    <span className="telemetry-label">Peers</span>{" "}
                    <span className="telemetry-val">{deltaState.stats.connected_peers}</span>
                  </span>
                  <span className="telemetry-pill">
                    <span className="telemetry-label">↓</span>{" "}
                    <span className="telemetry-val">{formatBytes(deltaState.stats.total_downloaded)}</span>
                  </span>
                  <span className="telemetry-pill">
                    <span className="telemetry-label">↑</span>{" "}
                    <span className="telemetry-val">{formatBytes(deltaState.stats.total_uploaded)}</span>
                  </span>
                </div>

                {capabilities.canAddTorrent && (
                  <button
                    type="button"
                    className="btn-primary btn-add-hero"
                    onClick={() => setAddSheetOpen(true)}
                    data-testid="open-add-torrent-btn"
                  >
                    + Add Torrent
                  </button>
                )}
              </div>
            </header>

            <div className="privacy-deck-wrap">
              <PrivacyStatusPill
                layout="bar"
                settings={settingsStore.committed}
                wsState={wsState}
                transportMode={sessionCtx.isLocalIpc ? "ipc" : "https"}
                scope={sessionCtx.scope}
                privacyHealth={statusInfo?.privacy_health ?? null}
                privacyHealthStale={privacyHealthStale}
                onOpenWizard={() => setWizardOpen(true)}
              />
            </div>

            <main
              id="main-content"
              tabIndex={-1}
              className={`app-main ${activeView === "settings" ? "is-settings-view" : ""}`}
            >
              {activeView === "torrents" ? (
                <div
                  className={`workspace-split ${selectedTorrent ? "has-inspector" : "no-inspector"}`}
                >
                  <TorrentTable
                    torrents={visibleTorrents}
                    totalCount={deltaState.stats.total_torrents}
                    downloadRatesById={downloadRatesById}
                    uploadRatesById={uploadRatesById}
                    selectedTorrentId={selectedTorrentId}
                    filter={filter}
                    search={search}
                    sort={sort}
                    desc={desc}
                    serverPaged={serverPaged}
                    offset={offset}
                    limit={limit}
                    serverTotalMatching={serverPage?.total_matching}
                    capabilities={capabilities}
                    isMobileLayout={isMobileLayout}
                    hidePrimaryToolbar={false}
                    density={uiPrefs.density}
                    progressDisplay={uiPrefs.progressDisplay}
                    compactColumnWidths={uiPrefs.compactColumnWidths}
                    hiddenCompactColumns={uiPrefs.hiddenCompactColumns}
                    onUpdateColumnWidth={handleUpdateColumnWidth}
                    onToggleColumnVisibility={handleToggleColumnVisibility}
                    onResetColumns={handleResetColumns}
                    onFilterChange={handleFilterChange}
                    onSearchChange={handleSearchChange}
                    onSortChange={setSort}
                    onDescToggle={handleDescToggle}
                    onServerPagedToggle={handleServerPagedToggle}
                    onOffsetChange={setOffset}
                    onSelectTorrent={setSelectedTorrentId}
                    onPauseTorrent={handlePauseAction}
                    onResumeTorrent={handleResumeAction}
                    onRecheckTorrent={handleRecheckAction}
                    onRemoveTorrent={handleRemoveAction}
                    onNotify={showToast}
                    onOpenAddTorrent={handleOpenAddTorrent}
                    unregisteredCount={queueCounts.unregistered}
                    collapsedGroups={collapsedGroups}
                    onToggleGroup={handleToggleGroup}
                    onOpenCreateTorrent={
                      capabilities.canCreateTorrent && transport.createTorrent
                        ? () => setCreateModalOpen(true)
                        : undefined
                    }
                    onOpenTrackerManager={
                      capabilities.canManageTrackers
                        ? () => setTrackerModalOpen(true)
                        : undefined
                    }
                    altSpeedActive={Boolean(scheduleInfo?.alt_active_now)}
                    onToggleAltSpeed={
                      capabilities.canManageAdminSettings && transport.updateAutomationSchedule
                        ? () => void handleToggleAltSpeed()
                        : undefined
                    }
                  />

                  {selectedTorrent && (
                    <InspectorPanel
                      torrent={selectedTorrent}
                      downloadRateBps={downloadRatesById.get(selectedTorrent.id)}
                      uploadRateBps={uploadRatesById.get(selectedTorrent.id)}
                      transport={transport}
                      capabilities={capabilities}
                      localScannerName={localScanner?.engine_name ?? null}
                      stagingDir={settingsStore.committed.stagingDir}
                      approvedSaveRoots={approvedSaveRoots}
                      onApprovedRootAuthorized={handleApprovedRootAuthorized}
                      onClusterRelocated={serverPaged ? () => void refreshServerPage() : undefined}
                      onPause={handlePauseAction}
                      onResume={handleResumeAction}
                      onRecheck={handleRecheckAction}
                      onRemove={handleRemoveAction}
                      onSelectTorrentFiles={handleSelectTorrentFiles}
                      onReleaseQuarantine={handleReleaseQuarantine}
                      onNotify={showToast}
                      onClose={handleCloseInspector}
                    />
                  )}
                </div>
              ) : (
                <SettingsView
                  store={settingsStore}
                  transport={transport}
                  capabilities={capabilities}
                  sessionScope={sessionCtx.scope}
                  detectedInterfaces={detectedInterfaces}
                  localScanner={localScanner}
                  lastLeakReport={lastLeakReport}
                  scheduleInfo={scheduleInfo}
                  uiPrefs={uiPrefs}
                  onUpdateTheme={handleUpdateTheme}
                  onUpdateAccent={handleUpdateAccent}
                  onUpdateDensity={handleUpdateDensity}
                  onUpdateProgressDisplay={handleUpdateProgressDisplay}
                  onUpdateCloseToTray={handleUpdateCloseToTray}
                  onUpdateNotifyOnComplete={handleUpdateNotifyOnComplete}
                  onUpdateMaskNotifications={handleUpdateMaskNotifications}
                  onSaveSchedule={handleSaveSchedule}
                  onExportDiagnostics={handleExportDiagnostics}
                  onRefreshInterfaces={refreshAdminNetwork}
                  onApprovedRootAuthorized={handleApprovedRootAuthorized}
                  onApprovedRootsReplaced={handleApprovedRootsReplaced}
                  onUpdateField={handleUpdateSettingField}
                  onCancel={handleCancelSettings}
                  onApply={handleApplySettings}
                  onOpenPhonePairing={() => setPairingModalOpen(true)}
                  onOpenLeakSelfTest={() => setLeakModalOpen(true)}
                  onOpenDebugLogs={
                    capabilities.canManageAdminSettings && transport.getDebugLogs
                      ? () => setDebugLogsOpen(true)
                      : undefined
                  }
                  debugModeEnabled={debugModeEnabled}
                  onOpenMigration={
                    capabilities.canAddTorrent &&
                    capabilities.canManageAdminSettings &&
                    transport.pickImportSource &&
                    transport.previewMigration &&
                    transport.executeMigration
                      ? () => setMigrationOpen(true)
                      : undefined
                  }
                  onOpenOrphanSweeper={
                    capabilities.canManageLifecycle && transport.scanOrphans
                      ? () => setOrphanModalOpen(true)
                      : undefined
                  }
                  onShutdownDaemon={handleShutdownDaemon}
                  onNotify={showToast}
                  applying={applyingSettings}
                  statusMessage={settingsStatusMsg}
                  errorMessages={settingsErrors}
                  externalSearchQuery={undefined}
                  onExternalSearchChange={undefined}
                  canApplyInPlaceUpdate={sessionCtx.canApplyInPlaceUpdate}
                  onUpdateSnapshotChange={setUpdateSnapshot}
                  requestedTab={settingsTabRequest}
                />
              )}
            </main>
          </div>
        </>
      )}

      <div className="floating-toast-stack" aria-live="polite" data-testid="floating-toast-region">
        {toast && (
          <div
            key={toast.id}
            role="status"
            className={`toast-card toast-${toast.tone}`}
            data-testid="app-toast"
          >
            <span className="toast-dot" aria-hidden="true" />
            <span className="toast-message">{toast.message}</span>
            <button
              type="button"
              className="btn-xs btn-ghost toast-dismiss"
              onClick={() => setToast(null)}
              aria-label="Dismiss feedback"
            >
              ✕
            </button>
          </div>
        )}
        {actionError && (
          <div role="alert" className="toast-card toast-error" data-testid="floating-action-error">
            <span className="toast-message">{actionError}</span>
            <button
              type="button"
              className="btn-xs btn-ghost toast-dismiss"
              onClick={() => setActionError(null)}
              aria-label="Dismiss notification"
            >
              ✕
            </button>
          </div>
        )}
      </div>

      <FirstRunWizard
        open={wizardOpen}
        initialSettings={settingsStore.committed}
        transport={transport}
        capabilities={capabilities}
        detectedInterfaces={detectedInterfaces}
        onRefreshInterfaces={() => void refreshAdminNetwork()}
        onApprovedRootAuthorized={handleApprovedRootAuthorized}
        onApprovedRootsReplaced={handleApprovedRootsReplaced}
        onComplete={handleWizardComplete}
        onRunLeakTest={async (draftCfg) => {
          const rep = await runKillSwitchLeakSelfTest(draftCfg, transport, leakProbeOverride);
          setLastLeakReport(rep);
          return rep;
        }}
        onDismiss={handleWizardDismiss}
      />

      <LeakSelfTestModal
        open={leakModalOpen}
        settings={settingsStore.committed}
        transport={transport}
        probeOverride={leakProbeOverride}
        onReportComplete={setLastLeakReport}
        onClose={() => setLeakModalOpen(false)}
      />

      <DebugLogsModal
        open={debugLogsOpen}
        transport={transport}
        initialEnabled={debugModeEnabled}
        onEnabledChange={setDebugModeEnabled}
        onExportDiagnostics={capabilities.canManageAdminSettings ? handleExportDiagnostics : undefined}
        onNotify={showToast}
        onClose={() => setDebugLogsOpen(false)}
      />

      <PhonePairingModal
        open={pairingModalOpen}
        transport={transport}
        capabilities={capabilities}
        certSpkiSha256={statusInfo?.cert_spki_sha256}
        onClose={() => setPairingModalOpen(false)}
      />

      <AddTorrentSheet
        open={addSheetOpen}
        transport={transport}
        capabilities={capabilities}
        approvedSaveRoots={approvedSaveRoots}
        defaultSavePath={settingsStore.committed.defaultSavePath}
        onApprovedRootAuthorized={handleApprovedRootAuthorized}
        initialSearchQuery={initialSearchQuery}
        onAdded={(newId) => {
          setAddSheetOpen(false);
          setSelectedTorrentId(newId);
          if (serverPaged) void refreshServerPage();
        }}
        onClose={() => setAddSheetOpen(false)}
      />

      <CreateTorrentModal
        open={createModalOpen}
        transport={transport}
        capabilities={capabilities}
        approvedSaveRoots={approvedSaveRoots}
        onApprovedRootAuthorized={handleApprovedRootAuthorized}
        onCreatedSeed={(newId) => {
          setSelectedTorrentId(newId);
          if (serverPaged) void refreshServerPage();
        }}
        onNotify={showToast}
        onClose={() => setCreateModalOpen(false)}
      />

      <TrackerManagerModal
        open={trackerModalOpen}
        transport={transport}
        capabilities={capabilities}
        onUpdated={() => {
          if (serverPaged) void refreshServerPage();
        }}
        onNotify={showToast}
        onClose={() => setTrackerModalOpen(false)}
      />

      <CommandPalette
        open={commandPaletteOpen}
        actions={commandPaletteActions}
        torrents={[...deltaState.byId.values()]}
        onSelectTorrent={(id) => {
          setActiveView("torrents");
          setSelectedTorrentId(id);
        }}
        onClose={() => setCommandPaletteOpen(false)}
      />

      <MigrationWizard
        open={migrationOpen}
        transport={transport}
        onCompleted={async (rep) => {
          await refreshAdminNetwork();
          if (serverPaged) {
            await refreshServerPage();
          }
          showToast(
            `Imported ${rep.imported_count} torrent${rep.imported_count === 1 ? "" : "s"} without re-hashing`,
            "success",
          );
        }}
        onClose={() => setMigrationOpen(false)}
      />

      <OrphanSweeperModal
        open={orphanModalOpen}
        transport={transport}
        capabilities={capabilities}
        onNotify={showToast}
        onClose={() => setOrphanModalOpen(false)}
      />

      <ClusterDeleteModal
        target={clusterDeleteTarget}
        transport={transport}
        capabilities={capabilities}
        onDeleted={(target, resp) => {
          setClusterDeleteTarget(null);
          if (selectedTorrentId !== null && (selectedTorrentId === target.torrentId || resp.removed_ids?.includes(selectedTorrentId))) {
            setSelectedTorrentId(null);
          }
          showToast(formatClusterDeleteToast(target.torrentName, resp), "info");
          if (serverPaged) void refreshServerPage();
        }}
        onClose={() => setClusterDeleteTarget(null)}
      />
    </div>
  );
};

export default App;
