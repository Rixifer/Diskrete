import React, { useCallback, useEffect, useId, useMemo, useRef, useState } from "react";
import "../styles/debug-logs.css";
import { revealAndEscapeBidi } from "../security/filenameSafety";
import type { ControlTransport } from "../transport/ControlTransport";
import type { DebugLogStatusResponse } from "../types/api";
import { formatBytes } from "../utils/format";
import { ModalDialog } from "./ModalDialog";

export type DebugLogCategory = "all" | "transfer" | "peers" | "trackers" | "dht" | "errors";

const CATEGORIES: Array<{ id: DebugLogCategory; label: string }> = [
  { id: "all", label: "All" },
  { id: "transfer", label: "Transfer" },
  { id: "peers", label: "Peers" },
  { id: "trackers", label: "Trackers" },
  { id: "dht", label: "DHT" },
  { id: "errors", label: "Errors" },
];

export interface DebugLogsModalProps {
  open: boolean;
  transport: ControlTransport;
  initialEnabled?: boolean;
  onEnabledChange?: (enabled: boolean) => void;
  onExportDiagnostics?: () => Promise<void> | void;
  onNotify?: (message: string, tone?: "info" | "success" | "warn") => void;
  onClose: () => void;
}

function classifyLogLine(line: string): "error" | "transfer" | "tracker" | "dht" | "peer" {
  const lower = line.toLowerCase();
  if (
    lower.includes("failed") ||
    lower.includes("err=") ||
    lower.includes("error") ||
    lower.includes("timed_out") ||
    lower.includes("quarantine") ||
    lower.includes("conflict")
  ) {
    return "error";
  }
  if (
    lower.includes("transfer tick") ||
    lower.includes("piece verified") ||
    lower.includes("event torrent_completed") ||
    lower.includes("event metadata_received")
  ) {
    return "transfer";
  }
  if (lower.includes("tracker ")) {
    return "tracker";
  }
  if (lower.includes("dht ")) {
    return "dht";
  }
  return "peer";
}

function matchesCategory(line: string, category: DebugLogCategory): boolean {
  if (category === "all") return true;
  const kind = classifyLogLine(line);
  switch (category) {
    case "transfer":
      return kind === "transfer";
    case "peers":
      return line.toLowerCase().includes("peer ");
    case "trackers":
      return kind === "tracker";
    case "dht":
      return kind === "dht";
    case "errors":
      return kind === "error";
    default:
      return true;
  }
}

export const DebugLogsModal: React.FC<DebugLogsModalProps> = ({
  open,
  transport,
  initialEnabled = false,
  onEnabledChange,
  onExportDiagnostics,
  onNotify,
  onClose,
}) => {
  const titleId = useId();
  const [status, setStatus] = useState<DebugLogStatusResponse | null>(null);
  const [debugEnabled, setDebugEnabled] = useState<boolean>(initialEnabled);
  const [livePaused, setLivePaused] = useState(false);
  const [autoScroll, setAutoScroll] = useState(true);
  const [category, setCategory] = useState<DebugLogCategory>("all");
  const [searchQuery, setSearchQuery] = useState("");
  const [busyAction, setBusyAction] = useState<"toggle" | "refresh" | "clear" | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [feedbackMsg, setFeedbackMsg] = useState<string | null>(null);
  const viewportRef = useRef<HTMLDivElement | null>(null);
  const canRevealLogs =
    typeof window !== "undefined" && Boolean(window.__BT_DESKTOP_BRIDGE__?.revealPath);

  const applyStatus = useCallback(
    (resp: DebugLogStatusResponse) => {
      setStatus(resp);
      setDebugEnabled(resp.enabled);
      onEnabledChange?.(resp.enabled);
    },
    [onEnabledChange],
  );

  const fetchLogs = useCallback(
    async (showBusy = false) => {
      if (!transport.getDebugLogs) return;
      if (showBusy) setBusyAction("refresh");
      try {
        const resp = await transport.getDebugLogs(200);
        applyStatus(resp);
        setErrorMsg(null);
      } catch (err) {
        setErrorMsg(err instanceof Error ? err.message : "Failed to load debug logs");
      } finally {
        if (showBusy) setBusyAction(null);
      }
    },
    [transport, applyStatus],
  );

  useEffect(() => {
    setDebugEnabled(initialEnabled);
  }, [initialEnabled]);

  useEffect(() => {
    if (!open) {
      setErrorMsg(null);
      setFeedbackMsg(null);
      return;
    }
    void fetchLogs(false);
  }, [open, fetchLogs]);

  useEffect(() => {
    if (!open || livePaused || !debugEnabled || !transport.getDebugLogs) {
      return;
    }
    const timer = window.setInterval(() => {
      void fetchLogs(false);
    }, 2000);
    return () => {
      window.clearInterval(timer);
    };
  }, [open, livePaused, debugEnabled, transport, fetchLogs]);

  const filteredLines = useMemo(() => {
    const raw = status?.lines ?? [];
    const q = searchQuery.trim().toLowerCase();
    return raw.filter((line) => {
      if (!matchesCategory(line, category)) return false;
      if (q && !line.toLowerCase().includes(q)) return false;
      return true;
    });
  }, [status?.lines, category, searchQuery]);

  useEffect(() => {
    if (!open || !autoScroll || livePaused) return;
    const el = viewportRef.current;
    if (el) {
      el.scrollTop = el.scrollHeight;
    }
  }, [open, autoScroll, livePaused, filteredLines.length]);

  const handleToggleDebugMode = async (next: boolean) => {
    if (!transport.setDebugMode || busyAction !== null) return;
    setBusyAction("toggle");
    setErrorMsg(null);
    setFeedbackMsg(null);
    try {
      const resp = await transport.setDebugMode(next);
      applyStatus(resp);
      const msg = resp.enabled ? "Debug Mode enabled" : "Debug Mode disabled";
      setFeedbackMsg(msg);
      onNotify?.(msg, resp.enabled ? "success" : "info");
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : "Failed to toggle Debug Mode");
    } finally {
      setBusyAction(null);
    }
  };

  const handleClearLogs = async () => {
    if (!transport.clearDebugLogs || busyAction !== null) return;
    setBusyAction("clear");
    setErrorMsg(null);
    setFeedbackMsg(null);
    try {
      const resp = await transport.clearDebugLogs();
      applyStatus(resp);
      setFeedbackMsg("Debug log cleared");
      onNotify?.("Debug log cleared", "info");
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : "Failed to clear debug log");
    } finally {
      setBusyAction(null);
    }
  };

  const handleCopyFiltered = async () => {
    setErrorMsg(null);
    const text = filteredLines.join("\n");
    try {
      if (typeof navigator !== "undefined" && navigator.clipboard?.writeText) {
        await navigator.clipboard.writeText(text);
        setFeedbackMsg(
          `Copied ${filteredLines.length} redacted line${filteredLines.length === 1 ? "" : "s"}`,
        );
        onNotify?.("Copied redacted debug logs", "success");
      } else {
        setFeedbackMsg("Clipboard unavailable in this environment; export diagnostics instead.");
      }
    } catch {
      setErrorMsg("Unable to write to clipboard");
    }
  };

  const handleRevealLogFolder = () => {
    const bridge = typeof window !== "undefined" ? window.__BT_DESKTOP_BRIDGE__ : undefined;
    const dir = status?.log_dir;
    if (!bridge?.revealPath || !dir) return;
    void bridge.revealPath(dir).catch((err: unknown) => {
      setErrorMsg(err instanceof Error ? err.message : "Failed to open logs folder");
    });
  };

  return (
    <ModalDialog
      open={open}
      labelledBy={titleId}
      onClose={onClose}
      cardClassName="modal-card modal-wide debug-logs-modal"
      cardTestId="debug-logs-modal"
    >
      <div className="debug-logs-header">
        <div className="debug-logs-header-copy">
          <div className="debug-logs-eyebrow">Diagnostics &amp; Transfer Trace</div>
          <h1 id={titleId} className="modal-title">
            Debug Mode &amp; Live Logs
          </h1>
          <p className="modal-subtitle">
            Trace peer dials, tracker announces, piece verification, and transfer throughput in real
            time with automatic secret redaction.
          </p>
        </div>

        <div className="debug-logs-header-right">
          <label className="debug-switch-label" htmlFor="debug-mode-switch">
            <span>Debug Mode</span>
            <input
              id="debug-mode-switch"
              type="checkbox"
              role="switch"
              {...({ switch: "" } as Record<string, string>)}
              checked={debugEnabled}
              disabled={busyAction === "toggle" || !transport.setDebugMode}
              onChange={(e) => void handleToggleDebugMode(e.target.checked)}
              data-testid="debug-mode-toggle"
            />
          </label>
          <button
            type="button"
            className="btn-ghost modal-close-btn"
            onClick={onClose}
            aria-label="Close debug logs"
            data-testid="close-debug-logs-btn"
          >
            ✕
          </button>
        </div>
      </div>

      <div className="debug-logs-body">
        <div className="debug-logs-meta-row">
          <div className="debug-logs-meta-left">
            <span
              className={`debug-status-pill ${debugEnabled ? "is-recording" : "is-idle"}`}
              data-testid="debug-mode-status-pill"
            >
              <span className="debug-status-dot" aria-hidden="true" />
              {debugEnabled ? (livePaused ? "Recording (Tail Paused)" : "Recording Live") : "Off"}
            </span>
            {status && (
              <span className="debug-meta-stat">
                {formatBytes(status.file_size_bytes)} /{" "}
                {status.max_bytes > 0 ? formatBytes(status.max_bytes) : "16 MiB"}
              </span>
            )}
            <span className="debug-meta-stat">
              {filteredLines.length} / {status?.lines.length ?? 0} lines
            </span>
          </div>
          <p className="debug-redaction-note">
            {status?.redaction_notice ??
              "Passkeys, tokens, URL credentials, cookies, and user home directories are redacted before writing."}
          </p>
        </div>

        <div className="debug-logs-toolbar">
          <div className="debug-logs-actions">
            <button
              type="button"
              className="btn-compact"
              onClick={() => setLivePaused((prev) => !prev)}
              disabled={!debugEnabled}
              data-testid="debug-logs-pause-btn"
            >
              {livePaused ? "Resume Tail" : "Pause Tail"}
            </button>
            <button
              type="button"
              className="btn-compact"
              onClick={() => void fetchLogs(true)}
              disabled={busyAction !== null || !transport.getDebugLogs}
              data-testid="debug-logs-refresh-btn"
            >
              {busyAction === "refresh" ? "Refreshing..." : "Refresh"}
            </button>
            <button
              type="button"
              className="btn-compact"
              onClick={() => void handleCopyFiltered()}
              disabled={filteredLines.length === 0}
              data-testid="debug-logs-copy-btn"
            >
              Copy Filtered
            </button>
            {canRevealLogs && (
              <button
                type="button"
                className="btn-compact"
                onClick={handleRevealLogFolder}
                disabled={!status?.log_dir}
                data-testid="debug-logs-open-folder-btn"
              >
                Open Log Folder
              </button>
            )}
            <button
              type="button"
              className="btn-compact"
              onClick={() => void handleClearLogs()}
              disabled={busyAction !== null || !transport.clearDebugLogs}
              data-testid="debug-logs-clear-btn"
            >
              {busyAction === "clear" ? "Clearing..." : "Clear Log"}
            </button>
            {onExportDiagnostics && (
              <button
                type="button"
                className="btn-compact"
                onClick={() => void onExportDiagnostics()}
                data-testid="debug-logs-export-btn"
              >
                Export Diagnostics
              </button>
            )}
          </div>
        </div>

        <div className="debug-logs-filter-row">
          <div className="debug-category-pills" role="group" aria-label="Log categories">
            {CATEGORIES.map((c) => (
              <button
                key={c.id}
                type="button"
                className="debug-category-pill"
                aria-pressed={category === c.id}
                onClick={() => setCategory(c.id)}
                data-testid={`debug-cat-${c.id}`}
              >
                {c.label}
              </button>
            ))}
          </div>

          <div className="debug-search-wrap">
            <input
              type="search"
              className="debug-search-input"
              aria-label="Filter debug log lines"
              placeholder="Filter by torrent id, piece, peer, error..."
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              data-testid="debug-logs-search-input"
            />
            <label className="debug-autoscroll-label">
              <input
                type="checkbox"
                checked={autoScroll}
                onChange={(e) => setAutoScroll(e.target.checked)}
                data-testid="debug-logs-autoscroll"
              />
              <span>Auto-scroll</span>
            </label>
          </div>
        </div>

        {errorMsg && (
          <p className="debug-logs-feedback is-error" role="alert">
            {errorMsg}
          </p>
        )}
        {!errorMsg && feedbackMsg && (
          <p className="debug-logs-feedback" role="status">
            {feedbackMsg}
          </p>
        )}

        <div
          ref={viewportRef}
          className="debug-log-viewport"
          role="log"
          aria-label="Live redacted debug log output"
          data-testid="debug-logs-viewport"
        >
          {filteredLines.length === 0 ? (
            <div className="debug-log-empty" data-testid="debug-logs-empty">
              {debugEnabled ? (
                <>
                  <strong>Waiting for engine activity matching current filters.</strong>
                  <span>
                    Active downloads emit peer dials, tracker announces, piece verifications, and
                    5-second transfer telemetry automatically.
                  </span>
                </>
              ) : (
                <>
                  <strong>Debug Mode is off.</strong>
                  <span>
                    Turn Debug Mode on above to start recording redacted engine and transfer logs
                    without restarting Diskrete.
                  </span>
                </>
              )}
            </div>
          ) : (
            filteredLines.map((line, idx) => {
              const kind = classifyLogLine(line);
              const safeText = revealAndEscapeBidi(line).safeDisplayName;
              return (
                <div key={`${idx}-${line.slice(0, 24)}`} className={`debug-log-line is-${kind}`}>
                  {safeText}
                </div>
              );
            })
          )}
        </div>
      </div>
    </ModalDialog>
  );
};
