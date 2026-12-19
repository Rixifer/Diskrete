import React, { useEffect, useMemo, useRef, useState } from "react";
import {
  analyzeTorrentSafety,
  inspectFilenameSafety,
  resolveFileSafety,
  revealAndEscapeBidi,
  type FilenameSafetyReport,
} from "../security/filenameSafety";
import type { RbacCapabilities } from "../security/rbac";
import {
  DEFAULT_INSPECTOR_HEIGHT_PX,
  MAX_INSPECTOR_HEIGHT_PX,
  MIN_INSPECTOR_HEIGHT_PX,
} from "../state/uiPreferences";
import type { ControlTransport } from "../transport/ControlTransport";
import type {
  FileEntryView,
  FileInspectResponse,
  LocalScanResponse,
  TorrentFilesResponse,
  TorrentTrackersResponse,
  TorrentView,
} from "../types/api";
import {
  groupFilesByDirectory,
  matchesFileCategory,
  matchesFileFilter,
  type FileCategoryFilter,
} from "../utils/fileFilter";
import {
  formatBytes,
  formatProgressPercent,
  formatSpeed,
  formatTorrentEta,
  formatTorrentSize,
  isMetadataPending,
  isPlayableMediaPath,
  resolveDisplayState,
} from "../utils/format";
import { ClusterSafetySection } from "./ClusterSafetySection";
import { ExecutableWarningBanner } from "./ExecutableWarningBanner";
import { HelpTip } from "./HelpTip";

type InspectorTab = "overview" | "files" | "peers" | "trackers" | "pieces";

const FILE_CATEGORY_PILLS: Array<{ id: FileCategoryFilter; label: string }> = [
  { id: "all", label: "All" },
  { id: "video", label: "Video" },
  { id: "audio", label: "Audio" },
  { id: "subtitles", label: "Subtitles" },
  { id: "risky", label: "Risky" },
];

const INITIAL_VISIBLE_FILES_CAP = 200;
const MINI_RING_RADIUS = 16.5;
const MINI_RING_CIRC = 2 * Math.PI * MINI_RING_RADIUS;

function renderInspectorStateIcon(stateClassName: string): React.ReactNode {
  switch (stateClassName) {
    case "state-downloading":
      return (
        <svg viewBox="0 0 16 16" width="12" height="12" fill="none" aria-hidden="true">
          <path
            d="M8 2.5v8.2m0 0-3-3m3 3 3-3M3.5 13.2h9"
            stroke="currentColor"
            strokeWidth="1.65"
            strokeLinecap="round"
            strokeLinejoin="round"
          />
        </svg>
      );
    case "state-seeding":
      return (
        <svg viewBox="0 0 16 16" width="12" height="12" fill="none" aria-hidden="true">
          <path
            d="M8 12.8V4.6m0 0-3 3m3-3 3 3M3.5 2.8h9"
            stroke="currentColor"
            strokeWidth="1.65"
            strokeLinecap="round"
            strokeLinejoin="round"
          />
        </svg>
      );
    case "state-quarantined":
    case "state-error":
      return (
        <svg viewBox="0 0 16 16" width="12" height="12" fill="none" aria-hidden="true">
          <path
            d="M8 2.2 13 4.3v3.5c0 3-2 5.4-5 6.2-3-.8-5-3.2-5-6.2V4.3L8 2.2Z"
            stroke="currentColor"
            strokeWidth="1.5"
            strokeLinejoin="round"
          />
          <path
            d="M8 5.6v3.1m0 2h.01"
            stroke="currentColor"
            strokeWidth="1.6"
            strokeLinecap="round"
          />
        </svg>
      );
    case "state-select-files":
      return (
        <svg viewBox="0 0 16 16" width="12" height="12" fill="none" aria-hidden="true">
          <rect x="2.5" y="2.8" width="11" height="10.4" rx="2.2" stroke="currentColor" strokeWidth="1.5" />
          <path
            d="M5.2 6.4h5.6M5.2 9.4h3.8"
            stroke="currentColor"
            strokeWidth="1.5"
            strokeLinecap="round"
          />
        </svg>
      );
    case "state-completed":
      return (
        <svg viewBox="0 0 16 16" width="12" height="12" fill="none" aria-hidden="true">
          <circle cx="8" cy="8" r="5.6" stroke="currentColor" strokeWidth="1.5" />
          <path
            d="m5.6 8.1 1.6 1.6 3.2-3.4"
            stroke="currentColor"
            strokeWidth="1.55"
            strokeLinecap="round"
            strokeLinejoin="round"
          />
        </svg>
      );
    default:
      return (
        <svg viewBox="0 0 16 16" width="12" height="12" fill="none" aria-hidden="true">
          <path d="M6 4.4v7.2M10 4.4v7.2" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" />
        </svg>
      );
  }
}

export interface InspectorPanelProps {
  torrent: TorrentView | null;
  downloadRateBps?: number;
  uploadRateBps?: number;
  transport: ControlTransport;
  capabilities: RbacCapabilities;
  localScannerName?: string | null;
  stagingDir?: string;
  approvedSaveRoots?: string[];
  onApprovedRootAuthorized?: (root: string) => void;
  heightPx?: number;
  onResizeHeight?: (nextHeightPx: number) => void;
  onClusterRelocated?: () => void;
  onPause: (id: number) => void;
  onResume: (id: number) => void;
  onRecheck: (id: number) => void;
  onRemove: (id: number, deleteFiles: boolean) => void;
  onSelectTorrentFiles?: (id: number, selectedIndices: number[], resume: boolean) => Promise<void> | void;
  onReleaseQuarantine?: (id: number) => Promise<void> | void;
  onNotify?: (message: string, tone?: "info" | "success" | "warn") => void;
  onClose?: () => void;
}

export const InspectorPanel: React.FC<InspectorPanelProps> = ({
  torrent,
  downloadRateBps,
  uploadRateBps,
  transport,
  capabilities,
  localScannerName,
  stagingDir,
  approvedSaveRoots,
  onApprovedRootAuthorized,
  heightPx = DEFAULT_INSPECTOR_HEIGHT_PX,
  onResizeHeight,
  onClusterRelocated,
  onPause,
  onResume,
  onRecheck,
  onRemove,
  onSelectTorrentFiles,
  onReleaseQuarantine,
  onNotify,
  onClose,
}) => {
  const [activeTab, setActiveTab] = useState<InspectorTab>("overview");
  const [filesInfo, setFilesInfo] = useState<TorrentFilesResponse | null>(null);
  const [filesLoading, setFilesLoading] = useState(false);
  const [filesError, setFilesError] = useState<string | null>(null);
  const [trackersInfo, setTrackersInfo] = useState<TorrentTrackersResponse | null>(null);
  const [trackersLoading, setTrackersLoading] = useState(false);
  const [trackersError, setTrackersError] = useState<string | null>(null);
  const [sequentialPending, setSequentialPending] = useState(false);
  const [sequentialState, setSequentialState] = useState<boolean | null>(null);
  const [activeStreamUrl, setActiveStreamUrl] = useState<string | null>(null);
  const [streamError, setStreamError] = useState<string | null>(null);

  const [inspectResults, setInspectResults] = useState<Record<number, FileInspectResponse>>({});
  const [inspectingIdx, setInspectingIdx] = useState<number | null>(null);
  const [scanResults, setScanResults] = useState<Record<number, LocalScanResponse>>({});
  const [scanningIdx, setScanningIdx] = useState<number | null>(null);
  const [copiedIdx, setCopiedIdx] = useState<number | null>(null);
  const [toolError, setToolError] = useState<string | null>(null);
  const [selectedIndices, setSelectedIndices] = useState<number[]>([]);
  const [selectionSubmitting, setSelectionSubmitting] = useState(false);
  const [quarantineSubmitting, setQuarantineSubmitting] = useState(false);
  const [previewGlob, setPreviewGlob] = useState("");
  const [previewCategory, setPreviewCategory] = useState<FileCategoryFilter>("all");
  const [previewShowLimit, setPreviewShowLimit] = useState(INITIAL_VISIBLE_FILES_CAP);
  const [filesGlob, setFilesGlob] = useState("");
  const [filesCategory, setFilesCategory] = useState<FileCategoryFilter>("all");
  const [filesShowLimit, setFilesShowLimit] = useState(INITIAL_VISIBLE_FILES_CAP);
  const [collapsedDirs, setCollapsedDirs] = useState<Set<string>>(() => new Set());
  const [liveHeight, setLiveHeight] = useState(heightPx);
  const [isResizing, setIsResizing] = useState(false);
  const tabRefs = useRef<Array<HTMLButtonElement | null>>([]);
  const activeTorrentIdRef = useRef<number | null>(torrent?.id ?? null);
  const resizeCleanupRef = useRef<(() => void) | null>(null);

  useEffect(() => {
    activeTorrentIdRef.current = torrent?.id ?? null;
  }, [torrent?.id]);

  useEffect(() => {
    return () => {
      activeTorrentIdRef.current = null;
      resizeCleanupRef.current?.();
      resizeCleanupRef.current = null;
    };
  }, []);

  useEffect(() => {
    setLiveHeight(heightPx);
  }, [heightPx]);

  useEffect(() => {
    setFilesInfo(null);
    setFilesError(null);
    setTrackersInfo(null);
    setTrackersError(null);
    setSequentialState(null);
    setActiveStreamUrl(null);
    setStreamError(null);
    setInspectResults({});
    setScanResults({});
    setInspectingIdx(null);
    setScanningIdx(null);
    setCopiedIdx(null);
    setToolError(null);
    setSelectedIndices([]);
    setSelectionSubmitting(false);
    setQuarantineSubmitting(false);
    setPreviewGlob("");
    setPreviewCategory("all");
    setPreviewShowLimit(INITIAL_VISIBLE_FILES_CAP);
    setFilesGlob("");
    setFilesCategory("all");
    setFilesShowLimit(INITIAL_VISIBLE_FILES_CAP);
    setCollapsedDirs(new Set());
  }, [torrent?.id]);

  useEffect(() => {
    if (!filesInfo) return;
    const realFiles = filesInfo.files.filter((f) => !f.is_pad);
    const safeDefaults = realFiles
      .filter((f) => (f.safety ? f.safety.default_selected : !resolveFileSafety(f).isFlagged))
      .map((f) => f.file_index);
    // Risky files are never pre-selected, including when every file is risky (the classic
    // single `Movie.mkv.exe` fake): the user must tick them explicitly or use "Select All".
    setSelectedIndices(safeDefaults);
  }, [filesInfo]);

  const torrentId = torrent?.id ?? null;
  const torrentName = torrent?.name;
  const torrentMetadataKnown = torrent?.metadata_known ?? false;

  useEffect(() => {
    if (torrentId === null || activeTab !== "trackers" || !transport.getTorrentTrackers) {
      return;
    }
    let cancelled = false;
    setTrackersLoading(true);
    setTrackersError(null);
    transport
      .getTorrentTrackers(torrentId)
      .then((resp) => {
        if (!cancelled) {
          setTrackersInfo(resp);
        }
      })
      .catch((err: unknown) => {
        if (!cancelled) {
          setTrackersError(err instanceof Error ? err.message : "Failed to load trackers");
        }
      })
      .finally(() => {
        if (!cancelled) {
          setTrackersLoading(false);
        }
      });
    return () => {
      cancelled = true;
    };
  }, [torrentId, activeTab, transport]);

  useEffect(() => {
    if (torrentId === null || !capabilities.canReadFilesOrStream) {
      return;
    }
    let cancelled = false;
    setFilesLoading(true);
    setFilesError(null);
    transport
      .getTorrentFiles(torrentId)
      .then((resp) => {
        if (!cancelled) {
          const safeDefaults = resp.files
            .filter(
              (f) => !f.is_pad && (f.safety ? f.safety.default_selected : !resolveFileSafety(f).isFlagged),
            )
            .map((f) => f.file_index);
          setFilesInfo(resp);
          setSelectedIndices(safeDefaults);
          setSequentialState(resp.sequential);
        }
      })
      .catch((err) => {
        if (!cancelled) {
          setFilesError(err instanceof Error ? err.message : "Failed to load torrent files");
        }
      })
      .finally(() => {
        if (!cancelled) {
          setFilesLoading(false);
        }
      });

    return () => {
      cancelled = true;
    };
  }, [torrentId, torrentMetadataKnown, transport, capabilities.canReadFilesOrStream]);

  const safetyAnalysis = useMemo(() => {
    const reports: Array<{ entry?: FileEntryView; report: FilenameSafetyReport }> = [];
    const relPaths: string[] = [];
    const relSizes: number[] = [];
    if (torrentName !== undefined) {
      const nameRep = inspectFilenameSafety(torrentName);
      if (nameRep.isFlagged) {
        reports.push({ report: nameRep });
      }
    }
    if (filesInfo) {
      for (const f of filesInfo.files) {
        if (f.is_pad) continue;
        relPaths.push(f.rel_path);
        relSizes.push(f.length);
        const rep = resolveFileSafety(f);
        reports.push({ entry: f, report: rep });
      }
    }
    const flaggedOnly = reports.filter((r) => r.report.isFlagged).map((r) => r.report);
    const computedSummary = analyzeTorrentSafety(
      torrentName ?? "",
      flaggedOnly,
      relPaths,
      relSizes,
    );
    const hasServerVerdicts = Boolean(filesInfo?.files.some((f) => !f.is_pad && f.safety));
    const summary = hasServerVerdicts && filesInfo?.safety_profile
      ? {
          profile: filesInfo.safety_profile,
          highRiskFiles: reports
            .filter((r) => r.report.isFlagged && (r.entry?.safety?.risk_level ?? "high_risk") === "high_risk")
            .map((r) => r.report),
          routineSoftwareFiles: reports
            .filter((r) => r.report.isFlagged && r.entry?.safety?.risk_level === "routine_software")
            .map((r) => r.report),
        }
      : computedSummary;
    return { reports, flaggedOnly, summary };
  }, [torrentName, filesInfo]);

  if (!torrent) {
    return (
      <aside className="inspector-panel empty" aria-label="Torrent Inspector">
        <div className="inspector-empty-copy">
          <p className="empty-state-title">No download selected</p>
          <p className="muted-text">
            Select a download to view files, peers, and safety checks.
          </p>
        </div>
      </aside>
    );
  }

  const torrentNameSafety = inspectFilenameSafety(torrent.name);
  const effectiveSequential = sequentialState ?? filesInfo?.sequential ?? false;
  const pctText = formatProgressPercent(torrent.progress_ppm);
  const effectiveDlRate = downloadRateBps ?? torrent.download_rate_bps ?? 0;
  const effectiveUlRate = uploadRateBps ?? torrent.upload_rate_bps ?? 0;
  const etaText = formatTorrentEta(torrent, effectiveDlRate);
  const displayState = resolveDisplayState(torrent);
  const sizeDisplay = formatTorrentSize(torrent);
  const metadataPending = isMetadataPending(torrent);

  const handleToggleSequential = async () => {
    if (!capabilities.canModifyTorrentOptions) return;
    setSequentialPending(true);
    try {
      const nextSeq = !effectiveSequential;
      await transport.setTorrentOptions(torrent.id, { sequential: nextSeq });
      setSequentialState(nextSeq);
      onNotify?.(
        nextSeq ? "Sequential streaming enabled" : "Sequential streaming disabled",
        "info",
      );
    } finally {
      setSequentialPending(false);
    }
  };

  const handleTriggerStream = (file: FileEntryView) => {
    setStreamError(null);
    const resolved = transport.resolveStreamUrl(file.stream_url, torrent.id, file.file_index);
    if (!resolved) {
      setActiveStreamUrl(null);
      setStreamError(
        `Blocked unsafe stream URL scheme for '${inspectFilenameSafety(file.rel_path).safeDisplayName}'.`,
      );
      return;
    }
    setActiveStreamUrl(resolved);
  };

  const formatBusyOrError = (err: unknown, fallback: string): string => {
    const raw = err instanceof Error ? err.message : fallback;
    const lower = raw.toLowerCase();
    if (lower.includes("429") || lower.includes("rate_limited") || lower.includes("rate limit")) {
      return "Inspection/scanner is currently busy. Please wait a moment and try again.";
    }
    return raw;
  };

  const handleInspectFile = async (file: FileEntryView) => {
    if (!transport.inspectTorrentFile) return;
    const reqTorrentId = torrent.id;
    activeTorrentIdRef.current = reqTorrentId;
    setToolError(null);
    setInspectingIdx(file.file_index);
    try {
      const res = await transport.inspectTorrentFile(reqTorrentId, file.file_index);
      if (activeTorrentIdRef.current !== reqTorrentId) return;
      setInspectResults((prev) => ({ ...prev, [file.file_index]: res }));
    } catch (err) {
      if (activeTorrentIdRef.current !== reqTorrentId) return;
      setToolError(formatBusyOrError(err, "Local file inspection failed"));
    } finally {
      if (activeTorrentIdRef.current === reqTorrentId) {
        setInspectingIdx(null);
      }
    }
  };

  const handleScanFile = async (file: FileEntryView) => {
    if (!transport.scanTorrentFile) return;
    const reqTorrentId = torrent.id;
    activeTorrentIdRef.current = reqTorrentId;
    setToolError(null);
    setScanningIdx(file.file_index);
    try {
      const res = await transport.scanTorrentFile(reqTorrentId, file.file_index);
      if (activeTorrentIdRef.current !== reqTorrentId) return;
      setScanResults((prev) => ({ ...prev, [file.file_index]: res }));
    } catch (err) {
      if (activeTorrentIdRef.current !== reqTorrentId) return;
      setToolError(formatBusyOrError(err, "Local OS scan failed"));
    } finally {
      if (activeTorrentIdRef.current === reqTorrentId) {
        setScanningIdx(null);
      }
    }
  };

  const handleCopySha = async (fileIdx: number, shaHex: string) => {
    try {
      if (typeof navigator !== "undefined" && navigator.clipboard?.writeText) {
        await navigator.clipboard.writeText(shaHex);
      }
      setCopiedIdx(fileIdx);
      onNotify?.("SHA-256 copied to clipboard", "success");
      setTimeout(() => {
        setCopiedIdx((cur) => (cur === fileIdx ? null : cur));
      }, 2000);
    } catch {
      // Clipboard API may be unavailable in restricted contexts.
    }
  };

  const pctRatio = Math.max(0, Math.min(1, torrent.progress_ppm / 1_000_000));
  const pctWhole = Math.round(pctRatio * 100);
  const miniRingOffset = MINI_RING_CIRC * (1 - (torrent.progress_ppm > 0 ? Math.max(0.04, pctRatio) : 0));
  const miniRingStroke =
    displayState.className === "state-quarantined" || displayState.className === "state-error"
      ? "var(--crimson-text)"
      : displayState.className === "state-seeding" || displayState.className === "state-completed"
        ? "var(--slate-text)"
        : "var(--accent-bright)";
  const clampHeight = (raw: number) =>
    Math.max(MIN_INSPECTOR_HEIGHT_PX, Math.min(MAX_INSPECTOR_HEIGHT_PX, Math.round(raw)));

  const handleStartResize = (e: React.PointerEvent<HTMLDivElement>) => {
    e.preventDefault();
    resizeCleanupRef.current?.();
    const startY = e.clientY;
    const startH = liveHeight;
    let latestH = startH;
    setIsResizing(true);

    const onMove = (ev: PointerEvent) => {
      latestH = clampHeight(startH + (startY - ev.clientY));
      setLiveHeight(latestH);
    };
    const cleanup = () => {
      window.removeEventListener("pointermove", onMove);
      window.removeEventListener("pointerup", onUp);
      if (resizeCleanupRef.current === cleanup) {
        resizeCleanupRef.current = null;
      }
    };
    const onUp = () => {
      setIsResizing(false);
      cleanup();
      onResizeHeight?.(latestH);
    };
    resizeCleanupRef.current = cleanup;
    window.addEventListener("pointermove", onMove);
    window.addEventListener("pointerup", onUp);
  };

  const tabItems: Array<[InspectorTab, string]> = [
    ["overview", "Overview"],
    [
      "files",
      `Files & Stream${filesInfo ? ` (${filesInfo.files.filter((f) => !f.is_pad).length})` : ""}`,
    ],
    ["peers", "Peers"],
    ["trackers", `Trackers${torrent.has_unregistered_tracker ? " (!)" : ""}`],
    ["pieces", "Pieces"],
  ];

  return (
    <aside
      className={`inspector-panel is-bottom-console ${isResizing ? "is-resizing" : ""}`}
      aria-label="Torrent Inspector"
      data-testid="inspector-panel"
      style={{ "--inspector-height": `${liveHeight}px` } as React.CSSProperties}
    >
      <div
        role="separator"
        tabIndex={0}
        aria-orientation="horizontal"
        aria-label="Resize torrent inspector"
        aria-valuemin={MIN_INSPECTOR_HEIGHT_PX}
        aria-valuemax={MAX_INSPECTOR_HEIGHT_PX}
        aria-valuenow={liveHeight}
        data-testid="inspector-resize-handle"
        className="inspector-resize-handle"
        onPointerDown={handleStartResize}
        onKeyDown={(e) => {
          if (e.key === "ArrowUp") {
            e.preventDefault();
            const next = clampHeight(liveHeight + 20);
            setLiveHeight(next);
            onResizeHeight?.(next);
          } else if (e.key === "ArrowDown") {
            e.preventDefault();
            const next = clampHeight(liveHeight - 20);
            setLiveHeight(next);
            onResizeHeight?.(next);
          }
        }}
      >
        <span className="inspector-resize-pill" aria-hidden="true" />
      </div>

      <div className="inspector-header">
        <div className="inspector-head-left">
          <div className="inspector-mini-ring" aria-hidden="true">
            <svg viewBox="0 0 38 38">
              <circle
                cx="19"
                cy="19"
                r={MINI_RING_RADIUS}
                fill="none"
                stroke="rgba(200, 168, 98, 0.16)"
                strokeWidth="2.4"
              />
              <circle
                className="inspector-mini-ring-arc"
                cx="19"
                cy="19"
                r={MINI_RING_RADIUS}
                fill="none"
                stroke={miniRingStroke}
                strokeWidth="2.4"
                strokeLinecap="round"
                strokeDasharray={MINI_RING_CIRC}
                strokeDashoffset={miniRingOffset}
                transform="rotate(-90 19 19)"
              />
            </svg>
            <span
              className={`inspector-mini-ring-pct tabular-nums${pctWhole >= 100 ? " is-three-digit" : ""}`}
            >
              {pctWhole}%
            </span>
          </div>

          <div className="inspector-head-text">
            <h2
              className="inspector-title"
              dir="ltr"
              title={torrentNameSafety.safeDisplayName}
            >
              {torrentNameSafety.safeDisplayName}
            </h2>
            <div className="inspector-subtitle tabular-nums">
              <span className={`state-pill ${displayState.className}`} title={displayState.hint}>
                <span className="state-pill-icon">{renderInspectorStateIcon(displayState.className)}</span>
                <span>{displayState.label}</span>
              </span>
              <span aria-hidden="true">·</span>
              <span>{pctText}</span>
              <span aria-hidden="true">·</span>
              <span>#{torrent.id}</span>
            </div>
          </div>
        </div>

        <div className="inspector-head-right">
          <div className="inspector-tabs" role="tablist" aria-label="Inspector sections">
            {tabItems.map(([tabId, label], idx) => (
              <button
                key={tabId}
                ref={(el) => {
                  tabRefs.current[idx] = el;
                }}
                type="button"
                role="tab"
                aria-selected={activeTab === tabId}
                data-testid={`inspector-tab-${tabId}`}
                className={`tab-btn ${activeTab === tabId ? "is-active" : ""}`}
                onClick={() => setActiveTab(tabId)}
                onKeyDown={(e) => {
                  if (e.key === "ArrowRight") {
                    e.preventDefault();
                    const nextIdx = (idx + 1) % tabItems.length;
                    const nextItem = tabItems[nextIdx];
                    if (nextItem) {
                      setActiveTab(nextItem[0]);
                      tabRefs.current[nextIdx]?.focus();
                    }
                  } else if (e.key === "ArrowLeft") {
                    e.preventDefault();
                    const prevIdx = (idx - 1 + tabItems.length) % tabItems.length;
                    const prevItem = tabItems[prevIdx];
                    if (prevItem) {
                      setActiveTab(prevItem[0]);
                      tabRefs.current[prevIdx]?.focus();
                    }
                  }
                }}
              >
                {label}
              </button>
            ))}
          </div>

          {onClose && (
            <button
              type="button"
              className="inspector-close-btn"
              onClick={onClose}
              data-testid="inspector-close-btn"
              aria-label="Close Inspector"
              title="Close Inspector (Esc)"
            >
              ✕
            </button>
          )}
        </div>
      </div>

      <div className="inspector-body">
        <ExecutableWarningBanner
          flaggedFiles={safetyAnalysis.flaggedOnly}
          contextProfile={safetyAnalysis.summary.profile}
        />

        {torrent.quarantine_reason && (() => {
          const normalizedStaging = stagingDir?.trim().replace(/[\\/]+$/, "").toLowerCase() ?? "";
          const normalizedSave = torrent.save_path.trim().replace(/[\\/]+$/, "").toLowerCase();
          const inStagingFolder =
            normalizedStaging.length > 0 &&
            (normalizedSave === normalizedStaging ||
              normalizedSave.startsWith(`${normalizedStaging}/`) ||
              normalizedSave.startsWith(`${normalizedStaging}\\`));
          return (
            <div role="alert" className="quarantine-alert-card" data-testid="quarantine-alert-banner">
              <div className="quarantine-alert-head">
                <strong>
                  {inStagingFolder
                    ? "Quarantined in Staging Folder"
                    : "Flagged by Safety Check (Paused)"}
                </strong>
                <HelpTip
                  topic={inStagingFolder ? "Quarantine Staging" : "Download Safety Warning"}
                  summary={
                    inStagingFolder
                      ? "Completed downloads are held in staging and checked before moving to your library."
                      : "Safety checks flagged this download. Because no separate staging folder is active, its files are already in your save folder: review or delete them before opening."
                  }
                  recommended="Delete files unless you expected this warning."
                />
              </div>
              <p className="quarantine-alert-reason">
                {revealAndEscapeBidi(torrent.quarantine_reason).safeDisplayName}
              </p>
              <div className="quarantine-actions">
                {capabilities.canManageAdminSettings ? (
                  <button
                    type="button"
                    className="btn-compact"
                    data-testid="release-quarantine-btn"
                    disabled={quarantineSubmitting}
                    onClick={() => {
                      setQuarantineSubmitting(true);
                      setToolError(null);
                      Promise.resolve(
                        onReleaseQuarantine
                          ? onReleaseQuarantine(torrent.id)
                          : transport.releaseTorrentQuarantine?.(torrent.id),
                      )
                        .catch((err) =>
                          setToolError(err instanceof Error ? err.message : "Failed to release quarantine"),
                        )
                        .finally(() => setQuarantineSubmitting(false));
                    }}
                  >
                    {quarantineSubmitting
                      ? "Releasing..."
                      : inStagingFolder
                        ? "Release to Library"
                        : "Clear Warning & Keep Files"}
                  </button>
                ) : (
                  <span className="muted-text" data-testid="quarantine-admin-required-note">
                    Admin sign-in required to release quarantined downloads.
                  </span>
                )}
                {capabilities.canRemoveTorrent && capabilities.canDeleteFiles && (
                  <button
                    type="button"
                    className="btn-compact btn-danger"
                    onClick={() => onRemove(torrent.id, true)}
                  >
                    Remove + Delete Files
                  </button>
                )}
              </div>
            </div>
          );
        })()}

        {torrent.awaiting_file_selection && (
          <div className="file-preview-card" data-testid="magnet-preview-card">
            {(() => {
              const nonPad = filesInfo ? filesInfo.files.filter((f) => !f.is_pad) : [];
              const safeIds = nonPad
                .filter((f) =>
                  f.safety ? f.safety.default_selected : !resolveFileSafety(f).isFlagged,
                )
                .map((f) => f.file_index);
              const flaggedCount = nonPad.length - safeIds.length;
              const allIds = nonPad.map((f) => f.file_index);
              const isFiltered =
                previewCategory !== "all" || previewGlob.trim() !== "";
              const filteredFiles = nonPad.filter((f) => {
                const rep = resolveFileSafety(f);
                return (
                  matchesFileCategory(f.rel_path, rep.isFlagged, previewCategory) &&
                  matchesFileFilter(f.rel_path, previewGlob)
                );
              });
              const matchingIds = filteredFiles.map((f) => f.file_index);
              const isSafePreset =
                nonPad.length > 0 &&
                selectedIndices.length === safeIds.length &&
                safeIds.every((id) => selectedIndices.includes(id));
              const isAllPreset =
                nonPad.length > 0 &&
                selectedIndices.length === allIds.length &&
                allIds.every((id) => selectedIndices.includes(id));
              const profileLabel =
                safetyAnalysis.summary.profile === "media"
                  ? "Media profile"
                  : safetyAnalysis.summary.profile === "software"
                    ? "Software profile"
                    : "Mixed profile";
              const visibleFiles = filteredFiles.slice(0, previewShowLimit);
              const dirGroups = groupFilesByDirectory(visibleFiles);
              const useDirGroups = dirGroups.length > 1 || (dirGroups.length === 1 && dirGroups[0]?.dirKey !== "");

              const renderPreviewRow = (file: FileEntryView, rowIdx: number) => {
                const rep = resolveFileSafety(file);
                const checked = selectedIndices.includes(file.file_index);
                return (
                  <label
                    key={file.file_index}
                    className={`file-preview-row ${rowIdx >= 10 ? "file-entry-deferred" : ""}`}
                  >
                    <input
                      type="checkbox"
                      checked={checked}
                      data-testid={`preview-file-checkbox-${file.file_index}`}
                      onChange={(e) => {
                        const isChecked = e.target.checked;
                        setSelectedIndices((prev) =>
                          isChecked
                            ? [...new Set([...prev, file.file_index])]
                            : prev.filter((idx) => idx !== file.file_index),
                        );
                      }}
                    />
                    <span className="file-preview-name" dir="ltr">
                      {rep.safeDisplayName}
                    </span>
                    <span className="file-preview-size">{formatBytes(file.length)}</span>
                    <span className={`badge ${rep.isFlagged ? "badge-risk" : "badge-safe"}`}>
                      {rep.isFlagged
                        ? rep.matchedExtension
                          ? `Risky (${rep.matchedExtension})`
                          : "Risky"
                        : "Safe"}
                    </span>
                  </label>
                );
              };

              return (
                <>
                  <div className="file-preview-head">
                    <div className="file-preview-copy">
                      <strong>Choose Files to Download</strong>
                      <p className="muted-text">
                        Paused before downloading. Pick the files you want to keep.
                      </p>
                      <p className="file-preview-privacy-note">
                        {torrent.is_private
                          ? "Private tracker · DHT & peer exchange disabled"
                          : "Public torrent · Standard peer discovery"}
                      </p>
                      {nonPad.length > 0 && (
                        <p className="file-profile-chip" data-testid="preview-safety-profile-note">
                          {profileLabel}
                          {flaggedCount > 0
                            ? ` · ${flaggedCount} risky file${flaggedCount === 1 ? "" : "s"} unchecked by default`
                            : " · No risky extensions detected"}
                        </p>
                      )}
                    </div>
                    <div className="file-preview-toolbar">
                      <button
                        type="button"
                        className={`btn-xs ${isSafePreset ? "is-active-preset" : ""}`}
                        aria-pressed={isSafePreset}
                        onClick={() => {
                          if (!filesInfo) return;
                          setSelectedIndices(safeIds);
                          onNotify?.(
                            `Selected ${safeIds.length} safe file${safeIds.length === 1 ? "" : "s"}`,
                            "info",
                          );
                        }}
                      >
                        Select Safe Only
                      </button>
                      <button
                        type="button"
                        className={`btn-xs ${isAllPreset ? "is-active-preset" : ""}`}
                        aria-pressed={isAllPreset}
                        onClick={() => {
                          if (!filesInfo) return;
                          setSelectedIndices(allIds);
                          onNotify?.(
                            `Selected all ${allIds.length} files`,
                            safeIds.length < allIds.length ? "warn" : "info",
                          );
                        }}
                      >
                        Select All
                      </button>
                      {isFiltered && matchingIds.length > 0 && (
                        <>
                          <button
                            type="button"
                            className="btn-xs"
                            data-testid="preview-select-matching-btn"
                            onClick={() => {
                              setSelectedIndices((prev) => [...new Set([...prev, ...matchingIds])]);
                            }}
                          >
                            Select Matching ({matchingIds.length})
                          </button>
                          <button
                            type="button"
                            className="btn-xs"
                            data-testid="preview-deselect-matching-btn"
                            onClick={() => {
                              const matchSet = new Set(matchingIds);
                              setSelectedIndices((prev) => prev.filter((id) => !matchSet.has(id)));
                            }}
                          >
                            Deselect Matching
                          </button>
                        </>
                      )}
                    </div>
                  </div>

                  {nonPad.length > 0 && (
                    <div className="file-filter-bar" data-testid="preview-file-filter-bar">
                      <div className="file-category-pills" role="group" aria-label="Filter files by type">
                        {FILE_CATEGORY_PILLS.map((pill) => (
                          <button
                            key={pill.id}
                            type="button"
                            className={`btn-xs ${previewCategory === pill.id ? "is-active-preset" : ""}`}
                            aria-pressed={previewCategory === pill.id}
                            data-testid={`preview-cat-${pill.id}`}
                            onClick={() => {
                              setPreviewCategory(pill.id);
                              setPreviewShowLimit(INITIAL_VISIBLE_FILES_CAP);
                            }}
                          >
                            {pill.label}
                          </button>
                        ))}
                      </div>
                      <input
                        type="search"
                        className="input-search file-filter-input"
                        aria-label="Filter preview files by glob or name"
                        placeholder="Filter (*.mkv, !*sample*)"
                        value={previewGlob}
                        onChange={(e) => {
                          setPreviewGlob(e.target.value);
                          setPreviewShowLimit(INITIAL_VISIBLE_FILES_CAP);
                        }}
                        data-testid="preview-file-glob-input"
                      />
                    </div>
                  )}

                  {filesInfo ? (
                    filteredFiles.length === 0 ? (
                      <p className="muted-text">No files match the active filter.</p>
                    ) : (
                      <>
                        <div className="file-preview-list">
                          {useDirGroups
                            ? dirGroups.map((group) => {
                                const collapsed = collapsedDirs.has(`preview:${group.dirKey}`);
                                const groupIds = group.files.map((f) => f.file_index);
                                const allGroupSelected =
                                  groupIds.length > 0 &&
                                  groupIds.every((id) => selectedIndices.includes(id));
                                return (
                                  <div key={group.dirKey || "__root"} className="file-dir-group">
                                    <div className="file-dir-header">
                                      <button
                                        type="button"
                                        className="file-dir-toggle"
                                        aria-expanded={!collapsed}
                                        onClick={() => {
                                          const key = `preview:${group.dirKey}`;
                                          setCollapsedDirs((prev) => {
                                            const next = new Set(prev);
                                            if (next.has(key)) next.delete(key);
                                            else next.add(key);
                                            return next;
                                          });
                                        }}
                                      >
                                        <span aria-hidden="true">{collapsed ? "▸" : "▾"}</span>
                                        <span className="file-dir-label" dir="ltr">
                                          {group.label}
                                        </span>
                                        <span className="muted-text">({group.files.length})</span>
                                      </button>
                                      <button
                                        type="button"
                                        className="btn-xs btn-ghost"
                                        onClick={() => {
                                          if (allGroupSelected) {
                                            const drop = new Set(groupIds);
                                            setSelectedIndices((prev) =>
                                              prev.filter((id) => !drop.has(id)),
                                            );
                                          } else {
                                            setSelectedIndices((prev) => [
                                              ...new Set([...prev, ...groupIds]),
                                            ]);
                                          }
                                        }}
                                      >
                                        {allGroupSelected ? "Uncheck folder" : "Check folder"}
                                      </button>
                                    </div>
                                    {!collapsed &&
                                      group.files.map((file, idx) => renderPreviewRow(file, idx))}
                                  </div>
                                );
                              })
                            : visibleFiles.map((file, idx) => renderPreviewRow(file, idx))}
                        </div>
                        {filteredFiles.length > visibleFiles.length && (
                          <button
                            type="button"
                            className="btn-xs"
                            onClick={() =>
                              setPreviewShowLimit((prev) => prev + INITIAL_VISIBLE_FILES_CAP)
                            }
                          >
                            Show {INITIAL_VISIBLE_FILES_CAP} more (
                            {filteredFiles.length - visibleFiles.length} remaining)
                          </button>
                        )}
                      </>
                    )
                  ) : (
                    <p className="muted-text">Loading file list...</p>
                  )}
                </>
              );
            })()}

            {capabilities.canModifyTorrentOptions && (
              <div className="file-preview-footer">
                <button
                  type="button"
                  className="btn-compact btn-primary"
                  data-testid="start-selected-download-btn"
                  disabled={selectionSubmitting || selectedIndices.length === 0}
                  onClick={() => {
                    setSelectionSubmitting(true);
                    setToolError(null);
                    Promise.resolve(
                      onSelectTorrentFiles
                        ? onSelectTorrentFiles(torrent.id, selectedIndices, true)
                        : transport.selectTorrentFiles?.(torrent.id, {
                            selected_indices: selectedIndices,
                            resume: true,
                          }),
                    )
                      .catch((err) =>
                        setToolError(err instanceof Error ? err.message : "File selection failed"),
                      )
                      .finally(() => setSelectionSubmitting(false));
                  }}
                >
                  {selectionSubmitting
                    ? "Starting..."
                    : `Start Selected Download (${selectedIndices.length})`}
                </button>
              </div>
            )}
          </div>
        )}

        {activeTab === "overview" && (
          <div className="inspector-overview-split">
            <div className="metric-cards-2x2 tabular-nums">
              <div className="metric-card">
                <span className="metric-card-label">Progress</span>
                <strong className="metric-card-value">{pctText}</strong>
                <div className="metric-micro-track" aria-hidden="true">
                  <div className="metric-micro-fill" style={{ width: `${Math.round(pctRatio * 100)}%` }} />
                </div>
                <span className="metric-card-sub">
                  {torrent.is_finished
                    ? "Completed"
                    : torrent.paused || torrent.awaiting_file_selection
                      ? "Paused"
                      : metadataPending
                        ? "Fetching metadata"
                        : `ETA ${etaText} · ${torrent.num_have}/${torrent.num_pieces} pcs`}
                </span>
              </div>
              <div className="metric-card">
                <span className="metric-card-label">Speed</span>
                <strong className="metric-card-value">
                  {effectiveDlRate > 0
                    ? `↓ ${formatSpeed(effectiveDlRate)}`
                    : effectiveUlRate > 0
                      ? `↑ ${formatSpeed(effectiveUlRate)}`
                      : "Idle"}
                </strong>
                <div className="metric-micro-track" aria-hidden="true">
                  <div
                    className={`metric-micro-fill${effectiveDlRate === 0 && effectiveUlRate > 0 ? " is-slate" : ""}`}
                    style={{ width: effectiveDlRate > 0 ? "68%" : effectiveUlRate > 0 ? "44%" : "0%" }}
                  />
                </div>
                <span className="metric-card-sub">
                  {effectiveDlRate > 0
                    ? effectiveUlRate > 0
                      ? `↑ ${formatSpeed(effectiveUlRate)}`
                      : "Downloading"
                    : effectiveUlRate > 0
                      ? "Seeding"
                      : torrent.paused || torrent.awaiting_file_selection
                        ? "Paused"
                        : "No active transfer"}
                </span>
              </div>
              <div className="metric-card">
                <span className="metric-card-label">Size</span>
                <strong className="metric-card-value">{sizeDisplay.primary}</strong>
                <span className="metric-card-sub">{sizeDisplay.sub}</span>
              </div>
              <div className="metric-card">
                <span className="metric-card-label">Peers</span>
                <strong className="metric-card-value">{torrent.connected_peers} active</strong>
                <span className="metric-card-sub">
                  {torrent.known_peers} known
                  {torrent.encrypted_peers !== undefined && torrent.connected_peers > 0
                    ? ` · ${torrent.encrypted_peers} obfuscated`
                    : ""}
                </span>
              </div>
            </div>

            <div className="inspector-meta-well tabular-nums">
              <div className="kv-row">
                <div className="kv-row-head">
                  <span className="kv-key">Save folder</span>
                  <button
                    type="button"
                    className="btn-xs"
                    onClick={() => {
                      const bridge = typeof window !== "undefined" ? window.__BT_DESKTOP_BRIDGE__ : undefined;
                      const safeSavePath = revealAndEscapeBidi(torrent.save_path).safeDisplayName;
                      if (bridge?.revealPath) {
                        void bridge.revealPath(torrent.save_path).then(
                          () => onNotify?.(`Opened ${safeSavePath}`, "info"),
                          (err: unknown) => {
                            const msg = err instanceof Error ? err.message : String(err);
                            onNotify?.(`Could not open folder: ${msg}`, "warn");
                          },
                        );
                      } else {
                        if (typeof navigator !== "undefined" && navigator.clipboard?.writeText) {
                          void navigator.clipboard.writeText(torrent.save_path);
                        }
                        onNotify?.(`Folder path copied: ${safeSavePath}`, "info");
                      }
                    }}
                  >
                    {typeof window !== "undefined" && window.__BT_DESKTOP_BRIDGE__?.revealPath
                      ? "Show in Folder"
                      : "Copy Path"}
                  </button>
                </div>
                <code className="kv-val mono-wrap" dir="ltr">
                  {revealAndEscapeBidi(torrent.save_path).safeDisplayName}
                </code>
              </div>

              <div className="kv-row">
                <div className="kv-row-head">
                  <span className="kv-key">Files</span>
                  <button
                    type="button"
                    className="btn-xs inspector-quick-files-btn"
                    data-testid="inspector-overview-browse-files-btn"
                    disabled={!capabilities.canReadFilesOrStream}
                    onClick={() => setActiveTab("files")}
                  >
                    Browse files &amp; streaming →
                  </button>
                </div>
              </div>

              <div className="kv-row">
                <div className="kv-row-head">
                  <span className="kv-key kv-key-with-help">
                    <span>Sequential Streaming</span>
                    <HelpTip
                      topic="Sequential Streaming"
                      summary="Downloads pieces in playback order from start to finish."
                      recommended="Turn on to watch video before the download completes."
                    />
                  </span>
                  <div className="kv-val">
                    <label className="inline-check">
                      <input
                        type="checkbox"
                        checked={effectiveSequential}
                        disabled={!capabilities.canModifyTorrentOptions || sequentialPending}
                        onChange={() => void handleToggleSequential()}
                      />
                      <span>
                        {effectiveSequential ? "Download in order (streaming)" : "Standard (fastest)"}
                      </span>
                    </label>
                  </div>
                </div>
              </div>

              <div className="kv-row">
                <div className="kv-row-head">
                  <span className="kv-key">Session transferred</span>
                  <span className="kv-val">
                    ↓ {formatBytes(torrent.downloaded_delta)} · ↑ {formatBytes(torrent.uploaded_delta)}
                  </span>
                </div>
              </div>

              <details className="inspector-tech-details" data-testid="inspector-tech-details">
                <summary className="inspector-tech-summary">
                  <span>Technical details</span>
                  <span className="inspector-tech-chevron" aria-hidden="true">
                    ▾
                  </span>
                </summary>
                <div className="inspector-tech-body">
                  <div className="kv-row">
                    <div className="kv-row-head">
                      <span className="kv-key">Info hash (v1)</span>
                      <button
                        type="button"
                        className="btn-xs"
                        onClick={() => {
                          if (typeof navigator !== "undefined" && navigator.clipboard?.writeText) {
                            void navigator.clipboard.writeText(torrent.info_hash_v1);
                          }
                          onNotify?.("Info hash copied to clipboard", "success");
                        }}
                      >
                        Copy
                      </button>
                    </div>
                    <code className="kv-val mono-wrap">{torrent.info_hash_v1}</code>
                  </div>
                  {torrent.info_hash_v2 && (
                    <div className="kv-row">
                      <div className="kv-row-head">
                        <span className="kv-key">Info hash (v2)</span>
                        <button
                          type="button"
                          className="btn-xs"
                          onClick={() => {
                            if (typeof navigator !== "undefined" && navigator.clipboard?.writeText) {
                              void navigator.clipboard.writeText(torrent.info_hash_v2!);
                            }
                            onNotify?.("Info hash (v2) copied to clipboard", "success");
                          }}
                        >
                          Copy
                        </button>
                      </div>
                      <code className="kv-val mono-wrap">{torrent.info_hash_v2}</code>
                    </div>
                  )}
                  <div className="kv-row">
                    <div className="kv-row-head">
                      <span className="kv-key">Tracker privacy</span>
                      <span className="kv-val">
                        {torrent.is_private
                          ? "Private tracker (DHT & peer exchange disabled)"
                          : "Public torrent (standard peer discovery)"}
                      </span>
                    </div>
                  </div>
                </div>
              </details>
            </div>

            <ClusterSafetySection
              torrent={torrent}
              transport={transport}
              capabilities={capabilities}
              approvedSaveRoots={approvedSaveRoots}
              onApprovedRootAuthorized={onApprovedRootAuthorized}
              onRelocated={onClusterRelocated}
              onNotify={onNotify}
            />
          </div>
        )}

        {activeTab === "files" && (
          <div className="files-tab">
            {!capabilities.canReadFilesOrStream && (
              <p className="muted-text">
                Your current access level cannot view files or stream media.
              </p>
            )}
            {filesLoading && <p className="muted-text">Loading file list...</p>}
            {filesError && <p className="error-text">{filesError}</p>}
            {toolError && (
              <div role="alert" className="error-banner">
                {toolError}
              </div>
            )}
            {streamError && (
              <div role="alert" data-testid="stream-url-error" className="error-banner">
                {streamError}
              </div>
            )}
            {activeStreamUrl && (
              <div className="stream-player-box" data-testid="stream-player-box">
                <div className="stream-player-head">
                  <span>Media Stream</span>
                  {!activeStreamUrl.startsWith("diskrete-stream:") &&
                    !activeStreamUrl.includes("diskrete-stream.localhost") && (
                      <a
                        href={activeStreamUrl}
                        target="_blank"
                        rel="noopener noreferrer"
                        className="btn-xs"
                      >
                        Open in new tab
                      </a>
                    )}
                </div>
                <video
                  controls
                  preload="metadata"
                  src={activeStreamUrl}
                  className="stream-video"
                />
              </div>
            )}
            {filesInfo && (() => {
              const nonPad = filesInfo.files.filter((f) => !f.is_pad);
              const filteredFiles = nonPad.filter((f) => {
                const rep = resolveFileSafety(f);
                return (
                  matchesFileCategory(f.rel_path, rep.isFlagged, filesCategory) &&
                  matchesFileFilter(f.rel_path, filesGlob)
                );
              });
              const visibleFiles = filteredFiles.slice(0, filesShowLimit);
              const dirGroups = groupFilesByDirectory(visibleFiles);
              const useDirGroups =
                dirGroups.length > 1 || (dirGroups.length === 1 && dirGroups[0]?.dirKey !== "");

              const renderFileCard = (file: FileEntryView, rowIdx: number) => {
                const rep = resolveFileSafety(file);
                const safeUrl = transport.resolveStreamUrl(
                  file.stream_url,
                  torrent.id,
                  file.file_index,
                );
                const isPlayable = Boolean(safeUrl) && isPlayableMediaPath(file.rel_path);
                const inspected = inspectResults[file.file_index];
                const scanned = scanResults[file.file_index];
                const hasMismatch = Boolean(inspected?.magic_mismatch_warning);
                const hasStaticWarnings = Boolean(
                  inspected?.static_warnings && inspected.static_warnings.length > 0,
                );
                const isMalware = scanned?.bucket === "malware";
                const isPua = scanned?.bucket === "pua_or_crack";

                return (
                  <li
                    key={file.file_index}
                    data-testid={`file-entry-${file.file_index}`}
                    className={`file-entry-card ${rowIdx >= 10 ? "file-entry-deferred" : ""} ${rep.isFlagged || hasMismatch || hasStaticWarnings || isMalware ? "is-flagged" : ""}`}
                  >
                    <div className="file-entry-header">
                      <div className="file-entry-main" dir="ltr">
                        <span className="file-rel-path">{rep.safeDisplayName}</span>
                        {rep.hasBidiOverride && (
                          <span
                            className="badge badge-danger"
                            data-testid={`file-badge-bidi-${file.file_index}`}
                          >
                            BIDI SPOOF
                          </span>
                        )}
                        {rep.hasDoubleExtensionSpoof && (
                          <span
                            className="badge badge-danger"
                            data-testid={`file-badge-double-${file.file_index}`}
                          >
                            DOUBLE EXT
                          </span>
                        )}
                        {rep.hasDangerousExtension && !rep.hasDoubleExtensionSpoof && (
                          <span
                            className="badge badge-danger"
                            data-testid={`file-badge-exe-${file.file_index}`}
                          >
                            EXE ({rep.matchedExtension})
                          </span>
                        )}
                      </div>
                      <span className="file-entry-size">{formatBytes(file.length)}</span>
                    </div>

                    <div className="file-entry-actions">
                      <div className="file-entry-actions-left">
                        {transport.inspectTorrentFile && capabilities.canControlTorrents && (
                          <button
                            type="button"
                            className="btn-xs"
                            disabled={inspectingIdx === file.file_index}
                            onClick={() => void handleInspectFile(file)}
                            data-testid={`file-inspect-btn-${file.file_index}`}
                            title="Verify file fingerprint and true file type locally"
                          >
                            {inspectingIdx === file.file_index ? "Checking..." : "SHA-256"}
                          </button>
                        )}
                        {transport.scanTorrentFile && capabilities.canManageAdminSettings && (
                          <button
                            type="button"
                            className="btn-xs"
                            disabled={scanningIdx === file.file_index}
                            onClick={() => void handleScanFile(file)}
                            data-testid={`file-scan-btn-${file.file_index}`}
                            title={
                              localScannerName
                                ? `Scan locally with ${localScannerName}`
                                : "Scan file locally with your antivirus"
                            }
                          >
                            {scanningIdx === file.file_index ? "Scanning..." : "Scan"}
                          </button>
                        )}
                      </div>
                      <button
                        type="button"
                        className={`btn-xs ${isPlayable ? "btn-primary" : ""}`}
                        onClick={() => handleTriggerStream(file)}
                      >
                        {safeUrl ? "Play / Stream" : "Stream (Blocked)"}
                      </button>
                    </div>

                    {inspected && (
                      <div
                        className="file-safety-detail"
                        data-testid={`file-inspect-result-${file.file_index}`}
                      >
                        {!inspected.exists ? (
                          <span className="muted-text">
                            Not saved to disk yet. Wait for pieces to finish downloading.
                          </span>
                        ) : (
                          <>
                            {inspected.magic_mismatch_warning && (
                              <div className="danger-banner compact-alert" role="alert">
                                <strong>Magic-Byte Mismatch:</strong>{" "}
                                {inspected.magic_mismatch_warning}
                              </div>
                            )}
                            {inspected.static_warnings &&
                              inspected.static_warnings.map((warn, wIdx) => (
                                <div key={wIdx} className="danger-banner compact-alert" role="alert">
                                  <strong>Safety Check:</strong> {warn}
                                </div>
                              ))}
                            {inspected.sha256_hex && (
                              <div className="sha-row">
                                <span className="kv-key">SHA-256</span>
                                <code className="sha-digest" title={inspected.sha256_hex}>
                                  {inspected.sha256_hex}
                                </code>
                                <button
                                  type="button"
                                  className="btn-xs"
                                  onClick={() =>
                                    void handleCopySha(file.file_index, inspected.sha256_hex!)
                                  }
                                >
                                  {copiedIdx === file.file_index ? "Copied" : "Copy"}
                                </button>
                              </div>
                            )}
                          </>
                        )}
                      </div>
                    )}

                    {scanned && (
                      <div
                        className={`file-scan-verdict ${
                          isMalware
                            ? "verdict-malware"
                            : isPua
                              ? "verdict-pua"
                              : scanned.bucket === "clean"
                                ? "verdict-clean"
                                : "verdict-neutral"
                        }`}
                        data-testid={`file-scan-result-${file.file_index}`}
                      >
                        <span
                          className={`badge ${
                            isMalware
                              ? "badge-danger"
                              : isPua
                                ? "badge-warn"
                                : scanned.bucket === "clean"
                                  ? "badge-pass"
                                  : "badge-neutral"
                          }`}
                        >
                          {scanned.bucket === "clean"
                            ? "CLEAN"
                            : isPua
                              ? "PUA / CRACK"
                              : isMalware
                                ? "MALWARE"
                                : scanned.bucket.toUpperCase()}
                        </span>
                        <span className="scan-summary-text">{scanned.summary}</span>
                      </div>
                    )}
                  </li>
                );
              };

              return (
                <>
                  {nonPad.length > 0 && (
                    <div className="file-filter-bar" data-testid="files-tab-filter-bar">
                      <div className="file-category-pills" role="group" aria-label="Filter torrent files by type">
                        {FILE_CATEGORY_PILLS.map((pill) => (
                          <button
                            key={pill.id}
                            type="button"
                            className={`btn-xs ${filesCategory === pill.id ? "is-active-preset" : ""}`}
                            aria-pressed={filesCategory === pill.id}
                            data-testid={`files-cat-${pill.id}`}
                            onClick={() => {
                              setFilesCategory(pill.id);
                              setFilesShowLimit(INITIAL_VISIBLE_FILES_CAP);
                            }}
                          >
                            {pill.label}
                          </button>
                        ))}
                      </div>
                      <input
                        type="search"
                        className="input-search file-filter-input"
                        aria-label="Filter files by glob or name"
                        placeholder="Filter (*.mkv, !*sample*)"
                        value={filesGlob}
                        onChange={(e) => {
                          setFilesGlob(e.target.value);
                          setFilesShowLimit(INITIAL_VISIBLE_FILES_CAP);
                        }}
                        data-testid="file-glob-filter-input"
                      />
                    </div>
                  )}

                  {filteredFiles.length === 0 ? (
                    <p className="muted-text">No files match the active filter.</p>
                  ) : useDirGroups ? (
                    <div className="file-dir-groups">
                      {dirGroups.map((group) => {
                        const collapsed = collapsedDirs.has(`files:${group.dirKey}`);
                        return (
                          <div key={group.dirKey || "__root"} className="file-dir-group">
                            <div className="file-dir-header">
                              <button
                                type="button"
                                className="file-dir-toggle"
                                aria-expanded={!collapsed}
                                onClick={() => {
                                  const key = `files:${group.dirKey}`;
                                  setCollapsedDirs((prev) => {
                                    const next = new Set(prev);
                                    if (next.has(key)) next.delete(key);
                                    else next.add(key);
                                    return next;
                                  });
                                }}
                              >
                                <span aria-hidden="true">{collapsed ? "▸" : "▾"}</span>
                                <span className="file-dir-label" dir="ltr">
                                  {group.label}
                                </span>
                                <span className="muted-text">({group.files.length})</span>
                              </button>
                            </div>
                            {!collapsed && (
                              <ul className="file-entry-list">
                                {group.files.map((file, idx) => renderFileCard(file, idx))}
                              </ul>
                            )}
                          </div>
                        );
                      })}
                    </div>
                  ) : (
                    <ul className="file-entry-list">
                      {visibleFiles.map((file, idx) => renderFileCard(file, idx))}
                    </ul>
                  )}

                  {filteredFiles.length > visibleFiles.length && (
                    <button
                      type="button"
                      className="btn-xs"
                      onClick={() => setFilesShowLimit((prev) => prev + INITIAL_VISIBLE_FILES_CAP)}
                    >
                      Show {INITIAL_VISIBLE_FILES_CAP} more (
                      {filteredFiles.length - visibleFiles.length} remaining)
                    </button>
                  )}
                </>
              );
            })()}
          </div>
        )}

        {activeTab === "peers" && (
          <div className="inspector-wide-grid tabular-nums">
            <div className="kv-row">
              <span className="kv-key">Connected peers</span>
              <span className="kv-val">{torrent.connected_peers}</span>
            </div>
            <div className="kv-row">
              <span className="kv-key kv-key-with-help">
                <span>Obfuscated peers (MSE/PE)</span>
                <HelpTip
                  topic="Obfuscated Peers (MSE/PE)"
                  summary="Shows how many active peer connections use MSE/PE stream obfuscation (not strong encryption)."
                  whyItProtects="Helps resist passive traffic-shaping and protocol fingerprinting."
                />
              </span>
              <span className="kv-val" data-testid="inspector-encrypted-peers">
                {torrent.encrypted_peers ?? 0} / {torrent.connected_peers}
              </span>
            </div>
            {(torrent.mse_fallback_peers ?? 0) > 0 && (
              <div className="kv-row">
                <span className="kv-key">Plaintext peers</span>
                <span className="kv-val">{torrent.mse_fallback_peers}</span>
              </div>
            )}
            <div className="kv-row">
              <span className="kv-key">Known peers</span>
              <span className="kv-val">{torrent.known_peers}</span>
            </div>
            <div className="kv-row">
              <span className="kv-key">Blocked peers</span>
              <span className="kv-val">{torrent.banned_peers}</span>
            </div>
            <div className="kv-row">
              <span className="kv-key">Peer discovery</span>
              <span className="kv-val">
                {torrent.is_private
                  ? "Private torrent: DHT, peer exchange, and local discovery disabled."
                  : "Public torrent: trackers, DHT, and peer exchange use your active network route."}
              </span>
            </div>
          </div>
        )}

        {activeTab === "trackers" && (
          <div className="inspector-trackers" data-testid="inspector-trackers-pane">
            {trackersLoading && <p className="muted-text">Loading tracker endpoints...</p>}
            {trackersError && (
              <p role="alert" className="field-error">
                {trackersError}
              </p>
            )}
            {!trackersLoading && !trackersError && trackersInfo && (
              <>
                <div className="inspector-grid">
                  <div className="kv-row">
                    <span className="kv-key">Primary tracker domain</span>
                    <span className="kv-val" data-testid="inspector-primary-tracker-domain">
                      {trackersInfo.primary_domain ?? torrent.primary_tracker_domain ?? "None"}
                    </span>
                  </div>
                  <div className="kv-row">
                    <span className="kv-key">Unregistered warning</span>
                    <span className="kv-val">
                      {trackersInfo.has_unregistered_tracker ? (
                        <span className="badge badge-risk" data-testid="inspector-unregistered-badge">
                          Unregistered on active trackers
                        </span>
                      ) : (
                        <span className="badge badge-safe">Healthy / Not unregistered</span>
                      )}
                    </span>
                  </div>
                </div>
                {trackersInfo.trackers.length === 0 ? (
                  <p className="muted-text">No tracker URLs configured on this torrent.</p>
                ) : (
                  <div className="tracker-list" style={{ marginTop: "0.75rem", display: "grid", gap: "0.5rem" }}>
                    {trackersInfo.trackers.map((tr, idx) => (
                      <div
                        key={`${tr.tier}-${idx}-${tr.url}`}
                        className="kv-row"
                        style={{ display: "grid", gap: "0.25rem", padding: "0.5rem 0.65rem" }}
                        data-testid={`inspector-tracker-row-${idx}`}
                      >
                        <div style={{ display: "flex", justifyContent: "space-between", gap: "0.5rem", alignItems: "center" }}>
                          <code dir="ltr" data-testid={`inspector-tracker-url-${idx}`}>
                            {tr.url}
                          </code>
                          <span
                            className={`badge ${
                              tr.error_class === "unregistered" || tr.error_class === "auth_or_passkey"
                                ? "badge-risk"
                                : tr.status === "working"
                                  ? "badge-safe"
                                  : ""
                            }`}
                          >
                            {tr.error_class !== "none" ? `${tr.status} (${tr.error_class})` : tr.status}
                          </span>
                        </div>
                        <div className="muted-text" style={{ fontSize: "0.82rem" }}>
                          Tier {tr.tier}
                          {tr.domain ? ` · ${tr.domain}` : ""}
                          {tr.fails > 0 ? ` · fails: ${tr.fails}` : ""}
                          {tr.is_session_public_tracker ? " · session public tracker" : ""}
                          {tr.message ? ` · ${tr.message}` : ""}
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </>
            )}
          </div>
        )}

        {activeTab === "pieces" && (
          <div className="files-tab tabular-nums">
            <div className="inspector-pieces-card">
              <div className="inspector-pieces-bar-head">
                <span>Piece completion</span>
                <strong>
                  {torrent.num_have} / {torrent.num_pieces} verified ({pctText})
                </strong>
              </div>
              <div className="inspector-pieces-track" aria-hidden="true">
                <div className="inspector-pieces-fill" style={{ width: `${Math.round(pctRatio * 100)}%` }} />
              </div>
            </div>
            <div className="inspector-wide-grid">
              <div className="kv-row">
                <span className="kv-key">Total pieces</span>
                <span className="kv-val">{torrent.num_pieces}</span>
              </div>
              <div className="kv-row">
                <span className="kv-key">Verified pieces</span>
                <span className="kv-val">{torrent.num_have}</span>
              </div>
              <div className="kv-row">
                <span className="kv-key">Saved to disk</span>
                <span className="kv-val">{torrent.num_flushed}</span>
              </div>
              <div className="kv-row">
                <span className="kv-key">Piece size</span>
                <span className="kv-val">
                  {filesInfo ? formatBytes(filesInfo.piece_length) : "Loading..."}
                </span>
              </div>
              <div className="kv-row">
                <span className="kv-key">Priority stream pieces</span>
                <span className="kv-val">
                  {filesInfo && filesInfo.header_pieces.length > 0
                    ? filesInfo.header_pieces.join(", ")
                    : "None"}
                </span>
              </div>
              <div className="kv-row">
                <span className="kv-key">Verification</span>
                <span className="kv-val">
                  {torrent.info_hash_v2 ? "SHA-256 (v2) + SHA-1" : "SHA-1 with auto-ban"}
                </span>
              </div>
            </div>
          </div>
        )}
      </div>

      {(capabilities.canControlTorrents || capabilities.canRemoveTorrent) && (
        <div className="inspector-footer">
          <div className="inspector-actions">
            {capabilities.canControlTorrents && (
              <div className="inspector-actions-safe">
                {torrent.paused ? (
                  <button
                    type="button"
                    className="btn-compact btn-primary"
                    onClick={() => onResume(torrent.id)}
                  >
                    Resume
                  </button>
                ) : (
                  <button
                    type="button"
                    className="btn-compact"
                    onClick={() => onPause(torrent.id)}
                  >
                    Pause
                  </button>
                )}
                <button
                  type="button"
                  className="btn-compact"
                  onClick={() => onRecheck(torrent.id)}
                >
                  Recheck
                </button>
              </div>
            )}
            {capabilities.canRemoveTorrent && (
              <div className="inspector-actions-danger">
                <button
                  type="button"
                  className="btn-compact btn-danger"
                  onClick={() => onRemove(torrent.id, false)}
                >
                  Remove
                </button>
                {capabilities.canDeleteFiles && (
                  <button
                    type="button"
                    className="btn-compact btn-danger"
                    onClick={() => onRemove(torrent.id, true)}
                  >
                    Delete Files
                  </button>
                )}
              </div>
            )}
          </div>
        </div>
      )}
    </aside>
  );
};
