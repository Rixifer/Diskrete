import React, { useEffect, useId, useMemo, useRef, useState } from "react";
import "../styles/orphan-sweeper.css";
import { revealAndEscapeBidi } from "../security/filenameSafety";
import type { RbacCapabilities } from "../security/rbac";
import { ApiTransportError, type ControlTransport } from "../transport/ControlTransport";
import type {
  OrphanEntry,
  OrphanScanReport,
  OrphanScanRequest,
  OrphanSweepMode,
  OrphanSweepReport,
} from "../types/api";
import { formatBytes } from "../utils/format";
import { ModalDialog } from "./ModalDialog";

export interface OrphanSweeperModalProps {
  open: boolean;
  transport: ControlTransport;
  capabilities: RbacCapabilities;
  onNotify?: (message: string, tone?: "info" | "success" | "warn") => void;
  onClose: () => void;
}

function parseOptionalPositiveInt(
  raw: string,
  maxCap: number,
  label: string,
): { ok: true; value: number | undefined } | { ok: false; error: string } {
  const trimmed = raw.trim();
  if (!trimmed) {
    return { ok: true, value: undefined };
  }
  if (!/^\d+$/.test(trimmed)) {
    return { ok: false, error: `${label} must be a positive whole number.` };
  }
  const n = Number(trimmed);
  if (!Number.isSafeInteger(n) || n < 1 || n > maxCap) {
    return { ok: false, error: `${label} must be between 1 and ${maxCap}.` };
  }
  return { ok: true, value: n };
}

function getEntryKey(entry: OrphanEntry, idx: number): string {
  return `${idx}:${entry.root}:${entry.rel_path}`;
}

function formatModifiedAge(modifiedSecs: number): string {
  if (!Number.isFinite(modifiedSecs) || modifiedSecs <= 0) {
    return "Unknown";
  }
  const diffSecs = Math.max(0, Math.floor(Date.now() / 1000) - Math.floor(modifiedSecs));
  if (diffSecs < 5) {
    return "Just now";
  }
  if (diffSecs < 60) {
    return `${diffSecs}s ago`;
  }
  const mins = Math.floor(diffSecs / 60);
  if (mins < 60) {
    return `${mins}m ago`;
  }
  const hours = Math.floor(mins / 60);
  if (hours < 24) {
    return `${hours}h ago`;
  }
  const days = Math.floor(hours / 24);
  if (days < 365) {
    return `${days}d ago`;
  }
  const years = Math.floor(days / 365);
  return `${years}y ago`;
}

function formatModifiedTooltip(modifiedSecs: number): string | undefined {
  if (!Number.isFinite(modifiedSecs) || modifiedSecs <= 0) {
    return undefined;
  }
  const date = new Date(modifiedSecs * 1000);
  return Number.isNaN(date.getTime()) ? undefined : date.toISOString();
}

const CheckIcon: React.FC<{ className?: string }> = ({ className }) => (
  <svg
    viewBox="0 0 12 12"
    fill="none"
    stroke="currentColor"
    strokeWidth={2}
    strokeLinecap="round"
    strokeLinejoin="round"
    className={className}
    aria-hidden="true"
  >
    <path d="M2.5 6.2 4.9 8.6 9.5 3.4" />
  </svg>
);

const ShieldIcon: React.FC<{ className?: string }> = ({ className }) => (
  <svg
    viewBox="0 0 16 16"
    fill="none"
    stroke="currentColor"
    strokeWidth={1.5}
    strokeLinecap="round"
    strokeLinejoin="round"
    className={className}
    aria-hidden="true"
  >
    <path d="M8 1.75 13 3.8v3.9c0 3.1-2.1 5.45-5 6.55-2.9-1.1-5-3.45-5-6.55V3.8L8 1.75Z" />
    <path d="m5.9 8.1 1.5 1.5 2.9-3" />
  </svg>
);

const WarnIcon: React.FC<{ className?: string }> = ({ className }) => (
  <svg
    viewBox="0 0 16 16"
    fill="none"
    stroke="currentColor"
    strokeWidth={1.5}
    strokeLinecap="round"
    strokeLinejoin="round"
    className={className}
    aria-hidden="true"
  >
    <path d="M8 2.2 14.2 13.2H1.8L8 2.2Z" />
    <path d="M8 6.4v3.4" />
    <circle cx="8" cy="11.5" r="0.6" fill="currentColor" stroke="none" />
  </svg>
);

const FolderAuditIcon: React.FC<{ className?: string }> = ({ className }) => (
  <svg
    viewBox="0 0 18 18"
    fill="none"
    stroke="currentColor"
    strokeWidth={1.5}
    strokeLinecap="round"
    strokeLinejoin="round"
    className={className}
    aria-hidden="true"
  >
    <path d="M2.5 4.8c0-.72.58-1.3 1.3-1.3h3.3l1.4 1.5h5.7c.72 0 1.3.58 1.3 1.3v6.9c0 .72-.58 1.3-1.3 1.3H3.8c-.72 0-1.3-.58-1.3-1.3V4.8Z" />
    <path d="M6.8 9.8h4.4" />
    <path d="M9 7.6V12" />
  </svg>
);

export const OrphanSweeperModal: React.FC<OrphanSweeperModalProps> = ({
  open,
  transport,
  capabilities,
  onNotify,
  onClose,
}) => {
  const titleId = useId();
  const maxDepthId = useId();
  const maxDepthErrId = useId();
  const maxEntriesId = useId();
  const maxEntriesErrId = useId();
  const confirmId = useId();
  const confirmErrId = useId();

  const maxDepthRef = useRef<HTMLInputElement | null>(null);
  const maxEntriesRef = useRef<HTMLInputElement | null>(null);
  const confirmCheckboxRef = useRef<HTMLInputElement | null>(null);
  const rescanBtnRef = useRef<HTMLButtonElement | null>(null);
  const selectAllRef = useRef<HTMLInputElement | null>(null);

  const [maxDepthText, setMaxDepthText] = useState("");
  const [maxEntriesText, setMaxEntriesText] = useState("");
  const [maxDepthError, setMaxDepthError] = useState<string | null>(null);
  const [maxEntriesError, setMaxEntriesError] = useState<string | null>(null);

  const [scanning, setScanning] = useState(false);
  const [scanError, setScanError] = useState<string | null>(null);
  const [scanReport, setScanReport] = useState<OrphanScanReport | null>(null);
  const [lastScanRequest, setLastScanRequest] = useState<OrphanScanRequest>({});
  const [selectedKeys, setSelectedKeys] = useState<Set<string>>(() => new Set());

  const [sweepMode, setSweepMode] = useState<OrphanSweepMode>("move_to_quarantine");
  const [confirmed, setConfirmed] = useState(false);
  const [confirmError, setConfirmError] = useState<string | null>(null);
  const [sweeping, setSweeping] = useState(false);
  const [sweepError, setSweepError] = useState<string | null>(null);
  const [staleTokenError, setStaleTokenError] = useState(false);
  const [sweepReport, setSweepReport] = useState<OrphanSweepReport | null>(null);
  const sessionRef = useRef(0);
  const mountedRef = useRef(true);
  const scanInFlightRef = useRef(false);
  const sweepInFlightRef = useRef(false);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      sessionRef.current += 1;
      scanInFlightRef.current = false;
      sweepInFlightRef.current = false;
    };
  }, []);

  useEffect(() => {
    sessionRef.current += 1;
    scanInFlightRef.current = false;
    sweepInFlightRef.current = false;
    setScanning(false);
    setSweeping(false);
    if (!open) return;
    setMaxDepthError(null);
    setMaxEntriesError(null);
    setScanError(null);
    setScanReport(null);
    setLastScanRequest({});
    setSelectedKeys(new Set());
    setSweepMode("move_to_quarantine");
    setConfirmed(false);
    setConfirmError(null);
    setSweepError(null);
    setStaleTokenError(false);
    setSweepReport(null);
  }, [open, transport]);

  useEffect(() => {
    if (staleTokenError) {
      rescanBtnRef.current?.focus();
    }
  }, [staleTokenError]);

  const entryCount = scanReport?.entries.length ?? 0;
  const allCandidatesSelected = entryCount > 0 && selectedKeys.size === entryCount;
  const someCandidatesSelected = selectedKeys.size > 0 && selectedKeys.size < entryCount;

  useEffect(() => {
    if (selectAllRef.current) {
      selectAllRef.current.indeterminate = someCandidatesSelected;
    }
  }, [someCandidatesSelected]);

  const selectedBytes = useMemo(() => {
    if (!scanReport) return 0;
    return scanReport.entries.reduce((sum, entry, idx) => {
      return selectedKeys.has(getEntryKey(entry, idx)) ? sum + entry.size_bytes : sum;
    }, 0);
  }, [scanReport, selectedKeys]);

  const selectAllCandidates = () => {
    if (!scanReport) return;
    setSelectedKeys(
      new Set(scanReport.entries.map((entry, idx) => getEntryKey(entry, idx))),
    );
  };

  const toggleAllCandidates = (checked: boolean) => {
    if (!scanReport) return;
    if (checked) {
      selectAllCandidates();
    } else {
      setSelectedKeys(new Set());
    }
  };

  const toggleEntryKey = (key: string) => {
    setSelectedKeys((prev) => {
      const next = new Set(prev);
      if (next.has(key)) {
        next.delete(key);
      } else {
        next.add(key);
      }
      return next;
    });
  };

  const runScan = async (overrideReq?: OrphanScanRequest) => {
    if (scanInFlightRef.current || sweepInFlightRef.current) return;
    setScanError(null);
    setSweepError(null);
    setStaleTokenError(false);
    setConfirmError(null);
    setSweepReport(null);

    if (!capabilities.canManageLifecycle || !transport.scanOrphans) {
      setScanError("Orphan scanning requires Desktop UI or Admin access.");
      return;
    }

    let req: OrphanScanRequest;
    if (overrideReq) {
      req = overrideReq;
    } else {
      const depthRes = parseOptionalPositiveInt(maxDepthText, 64, "Max depth");
      const entriesRes = parseOptionalPositiveInt(maxEntriesText, 250_000, "Max entries");
      setMaxDepthError(depthRes.ok ? null : depthRes.error);
      setMaxEntriesError(entriesRes.ok ? null : entriesRes.error);
      if (!depthRes.ok) {
        maxDepthRef.current?.focus();
        return;
      }
      if (!entriesRes.ok) {
        maxEntriesRef.current?.focus();
        return;
      }
      req = {
        ...(depthRes.value !== undefined ? { max_depth: depthRes.value } : {}),
        ...(entriesRes.value !== undefined ? { max_entries: entriesRes.value } : {}),
      };
    }

    const sessionId = sessionRef.current;
    scanInFlightRef.current = true;
    setScanning(true);
    try {
      const report = await transport.scanOrphans(req);
      if (!mountedRef.current || sessionRef.current !== sessionId) return;
      setScanReport(report);
      setLastScanRequest(req);
      setSelectedKeys(new Set(report.entries.map((entry, idx) => getEntryKey(entry, idx))));
      setConfirmed(false);
      setStaleTokenError(false);
    } catch (err) {
      if (!mountedRef.current || sessionRef.current !== sessionId) return;
      setScanError(err instanceof Error ? err.message : "Orphan scan failed");
    } finally {
      if (sessionRef.current === sessionId) {
        scanInFlightRef.current = false;
      }
      if (mountedRef.current && sessionRef.current === sessionId) {
        setScanning(false);
      }
    }
  };

  const handleScanSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    void runScan();
  };

  const executeSweep = async () => {
    if (sweepInFlightRef.current || scanInFlightRef.current) return;
    setSweepError(null);
    setConfirmError(null);

    if (!capabilities.canManageLifecycle || !transport.sweepOrphans) {
      setSweepError("Orphan sweeping requires Desktop UI or Admin access.");
      return;
    }
    if (!scanReport || staleTokenError || !allCandidatesSelected) {
      return;
    }
    if (!confirmed) {
      setConfirmError("Confirm the file list and sweep mode before continuing.");
      confirmCheckboxRef.current?.focus();
      return;
    }

    const sessionId = sessionRef.current;
    sweepInFlightRef.current = true;
    setSweeping(true);
    try {
      const result = await transport.sweepOrphans({
        mode: sweepMode,
        confirmation_token: scanReport.confirmation_token,
        ...(lastScanRequest.max_depth !== undefined ? { max_depth: lastScanRequest.max_depth } : {}),
        ...(lastScanRequest.max_entries !== undefined
          ? { max_entries: lastScanRequest.max_entries }
          : {}),
      });
      if (!mountedRef.current || sessionRef.current !== sessionId) return;
      setSweepReport(result);
      setScanReport(null);
      setSelectedKeys(new Set());
      setConfirmed(false);
      onNotify?.(
        result.mode === "delete"
          ? `Deleted ${result.swept_count} orphan file(s)`
          : `Moved ${result.swept_count} orphan file(s) to quarantine`,
        "success",
      );
    } catch (err) {
      if (!mountedRef.current || sessionRef.current !== sessionId) return;
      if (
        err instanceof ApiTransportError &&
        (err.status === 409 || err.code === "confirmation_token_mismatch")
      ) {
        setStaleTokenError(true);
        setConfirmed(false);
      } else {
        setSweepError(err instanceof Error ? err.message : "Orphan sweep failed");
      }
    } finally {
      if (sessionRef.current === sessionId) {
        sweepInFlightRef.current = false;
      }
      if (mountedRef.current && sessionRef.current === sessionId) {
        setSweeping(false);
      }
    }
  };

  const handleSweepSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    void executeSweep();
  };

  const hasScanEntries = Boolean(scanReport && scanReport.entries.length > 0);
  const footerSummary = hasScanEntries && scanReport
    ? `${formatBytes(selectedBytes)} selected · ${
        sweepMode === "delete" ? "Permanent delete" : "Quarantine"
      }`
    : scanning
      ? "Scanning approved folders..."
      : sweepReport
        ? `${sweepReport.mode === "delete" ? "Deleted" : "Quarantined"} ${sweepReport.swept_count} file${
            sweepReport.swept_count === 1 ? "" : "s"
          }`
        : "Confined root scan · symlinks refused";

  return (
    <ModalDialog
      open={open}
      labelledBy={titleId}
      onClose={onClose}
      cardClassName="modal-card modal-wide orphan-sweeper-dialog"
      cardTestId="orphan-sweeper-modal"
    >
      <div className="modal-header orphan-modal-header">
        <div>
          <span className="orphan-eyebrow">Confined Storage Audit</span>
          <h1 id={titleId} className="orphan-modal-title">
            Orphan File Sweeper
          </h1>
          <p className="muted-text">
            Scans approved download folders and staging for unowned files while refusing symlinks.
          </p>
        </div>
        <button
          type="button"
          className="modal-close-btn"
          onClick={onClose}
          aria-label="Close Orphan Sweeper"
        >
          <svg
            viewBox="0 0 12 12"
            fill="none"
            stroke="currentColor"
            strokeWidth={1.8}
            strokeLinecap="round"
            className="orphan-close-icon"
            aria-hidden="true"
          >
            <path d="M2.25 2.25 9.75 9.75M9.75 2.25 2.25 9.75" />
          </svg>
        </button>
      </div>

      <div className="modal-body orphan-modal-body">
        {!capabilities.canManageLifecycle ? (
          <div role="alert" className="error-banner" data-testid="orphan-rbac-denied">
            Orphan file scanning and sweeping require Desktop UI or Admin access.
          </div>
        ) : (
          <>
            <form
              noValidate
              onSubmit={handleScanSubmit}
              className="orphan-scope-well"
              data-testid="orphan-scan-form"
            >
              <div className="orphan-well-head">
                <h2 className="orphan-well-title">Scan Scope</h2>
                <span className="orphan-well-hint">
                  Optional traversal bounds; symlinks and junctions are always refused.
                </span>
              </div>

              <div className="orphan-scope-grid">
                <div className="orphan-field">
                  <label htmlFor={maxDepthId}>Max Traversal Depth (optional)</label>
                  <input
                    ref={maxDepthRef}
                    id={maxDepthId}
                    name="max_depth"
                    type="text"
                    inputMode="numeric"
                    value={maxDepthText}
                    placeholder="Default (16)"
                    aria-invalid={maxDepthError ? "true" : "false"}
                    aria-describedby={maxDepthError ? maxDepthErrId : undefined}
                    onChange={(e) => {
                      setMaxDepthText(e.target.value);
                      if (maxDepthError) setMaxDepthError(null);
                    }}
                    data-testid="orphan-max-depth-input"
                  />
                  {maxDepthError && (
                    <span id={maxDepthErrId} className="field-error">
                      {maxDepthError}
                    </span>
                  )}
                </div>

                <div className="orphan-field">
                  <label htmlFor={maxEntriesId}>Max Entries Cap (optional)</label>
                  <input
                    ref={maxEntriesRef}
                    id={maxEntriesId}
                    name="max_entries"
                    type="text"
                    inputMode="numeric"
                    value={maxEntriesText}
                    placeholder="Default (50000)"
                    aria-invalid={maxEntriesError ? "true" : "false"}
                    aria-describedby={maxEntriesError ? maxEntriesErrId : undefined}
                    onChange={(e) => {
                      setMaxEntriesText(e.target.value);
                      if (maxEntriesError) setMaxEntriesError(null);
                    }}
                    data-testid="orphan-max-entries-input"
                  />
                  {maxEntriesError && (
                    <span id={maxEntriesErrId} className="field-error">
                      {maxEntriesError}
                    </span>
                  )}
                </div>
              </div>
            </form>

            {scanError && (
              <div role="alert" className="error-banner" data-testid="orphan-scan-error">
                {scanError}
              </div>
            )}

            {!scanReport && !sweepReport && !scanError && (
              <div className="orphan-idle-card">
                <span className="orphan-idle-icon">
                  <FolderAuditIcon />
                </span>
                <div className="orphan-idle-copy">
                  <p className="orphan-idle-title">Ready to audit approved storage roots</p>
                  <p className="orphan-idle-desc">
                    Run Scan Folders to inspect unowned files, review reclaimable bytes, and verify a
                    single-use sweep token before quarantining or deleting anything.
                  </p>
                </div>
              </div>
            )}

            {scanReport && (
              <div className="orphan-results-stack" data-testid="orphan-scan-results">
                {/* 3-Tile KPI Strip */}
                <div className="orphan-kpi-strip" data-testid="orphan-scan-summary">
                  <div className="orphan-kpi-tile">
                    <span className="orphan-kpi-label">Orphan Candidates</span>
                    <span className="orphan-kpi-value">{scanReport.entries.length}</span>
                    <div className="orphan-kpi-sub">
                      <span data-testid="orphan-entry-count">
                        {scanReport.entries.length} orphan file
                        {scanReport.entries.length === 1 ? "" : "s"}
                      </span>
                      <span>·</span>
                      <span>{scanReport.scanned_entries} scanned</span>
                    </div>
                  </div>

                  <div className="orphan-kpi-tile">
                    <span className="orphan-kpi-label">Reclaimable Bytes</span>
                    <span className="orphan-kpi-value is-gold" data-testid="orphan-total-bytes">
                      {formatBytes(scanReport.total_bytes)}
                    </span>
                    <div className="orphan-kpi-sub">
                      <span>
                        {selectedKeys.size} of {scanReport.entries.length} selected
                      </span>
                      {hasScanEntries && (
                        <>
                          <span>·</span>
                          <span>{formatBytes(selectedBytes)}</span>
                        </>
                      )}
                    </div>
                  </div>

                  <div
                    className={`orphan-kpi-tile${
                      sweepMode === "delete" ? " is-action-delete" : ""
                    }`}
                  >
                    <span className="orphan-kpi-label">Selected Action</span>
                    <div
                      className={`orphan-kpi-action${
                        sweepMode === "delete" ? " is-delete" : ""
                      }`}
                    >
                      {sweepMode === "delete" ? (
                        <WarnIcon className="orphan-flag-icon" />
                      ) : (
                        <ShieldIcon className="orphan-flag-icon" />
                      )}
                      <span>
                        {sweepMode === "delete" ? "Permanently Delete" : "Move to Quarantine"}
                      </span>
                    </div>
                    <div className="orphan-kpi-sub">
                      <span className="orphan-kpi-token" data-testid="orphan-confirmation-token">
                        Token {scanReport.confirmation_token.slice(0, 12)}
                      </span>
                    </div>
                  </div>
                </div>

                {(scanReport.skipped_symlinks > 0 || scanReport.truncated) && (
                  <div className="orphan-audit-flags">
                    {scanReport.skipped_symlinks > 0 && (
                      <span
                        className="orphan-flag-state"
                        data-testid="orphan-skipped-symlinks-badge"
                      >
                        <WarnIcon className="orphan-flag-icon" />
                        <span>
                          Skipped {scanReport.skipped_symlinks} symlink
                          {scanReport.skipped_symlinks === 1 ? "" : "s"}
                        </span>
                      </span>
                    )}
                    {scanReport.truncated && (
                      <span className="orphan-flag-state" data-testid="orphan-truncated-badge">
                        <WarnIcon className="orphan-flag-icon" />
                        <span>Truncated at entry cap</span>
                      </span>
                    )}
                  </div>
                )}

                {scanReport.refused_symlinks.length > 0 && (
                  <div
                    role="status"
                    className="warn-banner orphan-refused-list"
                    data-testid="orphan-refused-symlinks"
                  >
                    <strong>Refused symlinks or junctions:</strong>
                    {scanReport.refused_symlinks.map((rawPath, idx) => {
                      const safe = revealAndEscapeBidi(rawPath);
                      return (
                        <div key={`${idx}-${rawPath}`} className="orphan-file-path" dir="ltr">
                          {safe.safeDisplayName}
                          {safe.bidiMarkers.length > 0 && (
                            <span className="orphan-bidi-tag">BiDi</span>
                          )}
                        </div>
                      );
                    })}
                  </div>
                )}

                {scanReport.entries.length === 0 ? (
                  <p role="status" className="orphan-empty-notice" data-testid="orphan-empty-notice">
                    No orphan files found in approved folders or staging directory.
                  </p>
                ) : (
                  <div className="orphan-table-card" data-testid="orphan-entries-list">
                    <div className="orphan-table-toolbar">
                      <div className="orphan-table-title">
                        <span>Audit Candidates</span>
                        <span className="orphan-table-count">
                          {selectedKeys.size} of {scanReport.entries.length} selected
                        </span>
                      </div>
                      <div className="orphan-table-hint">
                        {!allCandidatesSelected ? (
                          <button
                            type="button"
                            className="btn-xs"
                            onClick={selectAllCandidates}
                          >
                            Select all ({scanReport.entries.length})
                          </button>
                        ) : (
                          <span>Full scan batch verified</span>
                        )}
                      </div>
                    </div>

                    <div className="orphan-table-scroll">
                      <table className="orphan-audit-table">
                        <thead>
                          <tr>
                            <th className="is-check">
                              <span className="orphan-check-box">
                                <input
                                  ref={selectAllRef}
                                  type="checkbox"
                                  className="orphan-check-input"
                                  checked={allCandidatesSelected}
                                  aria-label="Select all orphan candidates"
                                  onChange={(e) => toggleAllCandidates(e.target.checked)}
                                />
                                <CheckIcon className="orphan-check-tick" />
                              </span>
                            </th>
                            <th>File Path</th>
                            <th>Root</th>
                            <th className="is-num">Age</th>
                            <th className="is-num">Size</th>
                          </tr>
                        </thead>
                        <tbody>
                          {scanReport.entries.map((entry, idx) => {
                            const key = getEntryKey(entry, idx);
                            const isChecked = selectedKeys.has(key);
                            const relSafe = revealAndEscapeBidi(entry.rel_path);
                            const pathSafe = revealAndEscapeBidi(entry.path);
                            const rootSafe = revealAndEscapeBidi(entry.root);
                            const hasBidi =
                              relSafe.bidiMarkers.length > 0 ||
                              pathSafe.bidiMarkers.length > 0 ||
                              rootSafe.bidiMarkers.length > 0;
                            const ageLabel = formatModifiedAge(entry.modified_secs);
                            const ageTooltip = formatModifiedTooltip(entry.modified_secs);

                            return (
                              <tr key={key} className={isChecked ? "is-selected" : undefined}>
                                <td className="is-check">
                                  <span className="orphan-check-box">
                                    <input
                                      type="checkbox"
                                      className="orphan-check-input"
                                      checked={isChecked}
                                      aria-label={`Select ${relSafe.safeDisplayName}`}
                                      onChange={() => toggleEntryKey(key)}
                                    />
                                    <CheckIcon className="orphan-check-tick" />
                                  </span>
                                </td>
                                <td className="is-file">
                                  <div className="orphan-file-name" dir="ltr">
                                    {relSafe.safeDisplayName}
                                    {hasBidi && <span className="orphan-bidi-tag">BiDi</span>}
                                  </div>
                                  <div className="orphan-file-path" dir="ltr">
                                    {pathSafe.safeDisplayName}
                                  </div>
                                </td>
                                <td className="is-root orphan-root-cell" dir="ltr">
                                  {rootSafe.safeDisplayName}
                                </td>
                                <td
                                  className="is-num is-age orphan-age-cell"
                                  title={ageTooltip}
                                >
                                  {ageLabel}
                                </td>
                                <td className="is-num is-size orphan-size-cell">
                                  {formatBytes(entry.size_bytes)}
                                </td>
                              </tr>
                            );
                          })}
                        </tbody>
                      </table>
                    </div>

                    {!allCandidatesSelected && (
                      <div role="status" className="orphan-batch-note">
                        <span>
                          Confirmation token {scanReport.confirmation_token.slice(0, 12)} applies
                          to all {scanReport.entries.length} scanned candidates. Select all files to
                          execute sweep.
                        </span>
                        <button
                          type="button"
                          className="btn-xs"
                          onClick={selectAllCandidates}
                        >
                          Select All
                        </button>
                      </div>
                    )}
                  </div>
                )}

                {hasScanEntries && (
                  <form
                    noValidate
                    onSubmit={handleSweepSubmit}
                    className="orphan-sweep-form"
                    data-testid="orphan-sweep-form"
                  >
                    <fieldset className="orphan-mode-fieldset">
                      <legend>Sweep Action</legend>
                      <div className="orphan-mode-grid">
                        <label
                          className={`orphan-mode-card${
                            sweepMode === "move_to_quarantine" ? " is-selected" : ""
                          }`}
                        >
                          <input
                            type="radio"
                            name="sweep_mode"
                            value="move_to_quarantine"
                            className="orphan-mode-radio"
                            checked={sweepMode === "move_to_quarantine"}
                            onChange={() => {
                              setSweepMode("move_to_quarantine");
                              setConfirmed(false);
                              setConfirmError(null);
                            }}
                            data-testid="orphan-mode-quarantine"
                          />
                          <div className="orphan-mode-body">
                            <div className="orphan-mode-head">
                              <span className="orphan-mode-title">Move to Quarantine</span>
                              <span className="orphan-mode-state">Recommended</span>
                            </div>
                            <span className="orphan-mode-sub">.diskrete-quarantine</span>
                            <span className="orphan-mode-desc">
                              Isolates unowned files into a quarantine folder inside each root so
                              they can still be inspected or restored.
                            </span>
                          </div>
                        </label>

                        <label
                          className={`orphan-mode-card is-destructive${
                            sweepMode === "delete" ? " is-selected" : ""
                          }`}
                        >
                          <input
                            type="radio"
                            name="sweep_mode"
                            value="delete"
                            className="orphan-mode-radio"
                            checked={sweepMode === "delete"}
                            onChange={() => {
                              setSweepMode("delete");
                              setConfirmed(false);
                              setConfirmError(null);
                            }}
                            data-testid="orphan-mode-delete"
                          />
                          <div className="orphan-mode-body">
                            <div className="orphan-mode-head">
                              <span className="orphan-mode-title">Permanently Delete</span>
                              <span className="orphan-mode-state">Irreversible</span>
                            </div>
                            <span className="orphan-mode-sub">Immediate unlink</span>
                            <span className="orphan-mode-desc">
                              Removes unowned files directly from disk without quarantine recovery
                              (cannot be undone).
                            </span>
                          </div>
                        </label>
                      </div>
                    </fieldset>

                    {sweepMode === "delete" && (
                      <div
                        role="status"
                        className="warn-banner orphan-banner-with-icon"
                        data-testid="orphan-delete-warning"
                      >
                        <WarnIcon className="orphan-banner-icon" />
                        <div className="orphan-banner-body">
                          <span>
                            Permanent deletion removes files directly without moving them to{" "}
                            <code>.diskrete-quarantine</code>.
                          </span>
                        </div>
                      </div>
                    )}

                    <div
                      className={`orphan-confirm-well${confirmError ? " has-error" : ""}`}
                    >
                      <label className="orphan-confirm-label" htmlFor={confirmId}>
                        <span className="orphan-check-box">
                          <input
                            ref={confirmCheckboxRef}
                            id={confirmId}
                            name="confirm_sweep"
                            type="checkbox"
                            className={`orphan-check-input${
                              sweepMode === "delete" ? " is-crimson" : ""
                            }`}
                            checked={confirmed}
                            aria-invalid={confirmError ? "true" : "false"}
                            aria-describedby={confirmError ? confirmErrId : undefined}
                            onChange={(e) => {
                              setConfirmed(e.target.checked);
                              if (e.target.checked && confirmError) {
                                setConfirmError(null);
                              }
                            }}
                            data-testid="orphan-confirm-checkbox"
                          />
                          <CheckIcon className="orphan-check-tick" />
                        </span>
                        <span>
                          I reviewed these {scanReport.entries.length} orphan file
                          {scanReport.entries.length === 1 ? "" : "s"} (
                          {formatBytes(scanReport.total_bytes)}) and want to{" "}
                          {sweepMode === "delete"
                            ? "permanently delete them"
                            : "move them to quarantine"}
                          .
                        </span>
                      </label>
                      {confirmError && (
                        <span
                          id={confirmErrId}
                          className="field-error"
                          data-testid="orphan-confirm-error"
                        >
                          {confirmError}
                        </span>
                      )}
                    </div>

                    {staleTokenError && (
                      <div
                        role="alert"
                        className="warn-banner orphan-banner-with-icon"
                        data-testid="orphan-stale-token-alert"
                      >
                        <WarnIcon className="orphan-banner-icon" />
                        <div className="orphan-banner-body">
                          <div>
                            Files on disk or active torrents changed since this scan completed. No
                            files were modified; run a fresh scan before sweeping.
                          </div>
                          <div className="orphan-stale-actions">
                            <button
                              ref={rescanBtnRef}
                              type="button"
                              className="btn-primary btn-compact"
                              disabled={scanning}
                              onClick={() => void runScan(lastScanRequest)}
                              data-testid="orphan-rescan-btn"
                            >
                              {scanning ? "Scanning..." : "Re-scan Now"}
                            </button>
                          </div>
                        </div>
                      </div>
                    )}

                    {sweepError && (
                      <div role="alert" className="error-banner" data-testid="orphan-sweep-error">
                        {sweepError}
                      </div>
                    )}
                  </form>
                )}
              </div>
            )}

            {sweepReport && (
              <div
                role="status"
                className="success-banner orphan-result-card"
                data-testid="orphan-sweep-result"
              >
                <strong>
                  {sweepReport.mode === "delete" ? "Deleted" : "Quarantined"}{" "}
                  {sweepReport.swept_count} file{sweepReport.swept_count === 1 ? "" : "s"} (
                  {formatBytes(sweepReport.reclaimed_bytes)})
                </strong>
                {sweepReport.quarantined_paths.length > 0 && (
                  <div className="orphan-refused-list">
                    {sweepReport.quarantined_paths.map((qPath, idx) => (
                      <div key={`${idx}-${qPath}`} className="orphan-file-path" dir="ltr">
                        {revealAndEscapeBidi(qPath).safeDisplayName}
                      </div>
                    ))}
                  </div>
                )}
                {sweepReport.failed.length > 0 && (
                  <div className="error-banner">
                    {sweepReport.failed.map((f, idx) => (
                      <div key={`${idx}-${f.path}`} dir="ltr">
                        {revealAndEscapeBidi(f.path).safeDisplayName}: {f.reason}
                      </div>
                    ))}
                  </div>
                )}
              </div>
            )}
          </>
        )}
      </div>

      <div className="modal-footer orphan-modal-footer">
        <div className="orphan-footer-left">
          <button type="button" className="btn-compact" onClick={onClose}>
            Close
          </button>
          {capabilities.canManageLifecycle && (
            <span className="orphan-footer-status">{footerSummary}</span>
          )}
        </div>

        {capabilities.canManageLifecycle && (
          <div className="orphan-footer-actions">
            <button
              type="button"
              className={hasScanEntries ? "btn-compact" : "btn-primary btn-compact"}
              disabled={scanning || !transport.scanOrphans}
              onClick={() => void runScan()}
              data-testid="orphan-scan-btn"
            >
              {scanning ? "Scanning..." : "Scan Folders"}
            </button>

            {hasScanEntries && (
              <button
                type="button"
                className={
                  sweepMode === "delete"
                    ? "orphan-delete-cta btn-compact"
                    : "btn-primary btn-compact"
                }
                disabled={
                  sweeping ||
                  staleTokenError ||
                  !transport.sweepOrphans ||
                  !allCandidatesSelected
                }
                onClick={() => void executeSweep()}
                data-testid="orphan-sweep-submit-btn"
              >
                {sweeping
                  ? sweepMode === "delete"
                    ? "Deleting..."
                    : "Quarantining..."
                  : sweepMode === "delete"
                    ? "Delete Selected"
                    : "Quarantine Selected"}
              </button>
            )}
          </div>
        )}
      </div>
    </ModalDialog>
  );
};
