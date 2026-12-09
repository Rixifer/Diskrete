import React, { useEffect, useId, useRef, useState } from "react";
import { revealAndEscapeBidi } from "../security/filenameSafety";
import type { RbacCapabilities } from "../security/rbac";
import { ApiTransportError, type ControlTransport } from "../transport/ControlTransport";
import type {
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

  const [maxDepthText, setMaxDepthText] = useState("");
  const [maxEntriesText, setMaxEntriesText] = useState("");
  const [maxDepthError, setMaxDepthError] = useState<string | null>(null);
  const [maxEntriesError, setMaxEntriesError] = useState<string | null>(null);

  const [scanning, setScanning] = useState(false);
  const [scanError, setScanError] = useState<string | null>(null);
  const [scanReport, setScanReport] = useState<OrphanScanReport | null>(null);
  const [lastScanRequest, setLastScanRequest] = useState<OrphanScanRequest>({});

  const [sweepMode, setSweepMode] = useState<OrphanSweepMode>("move_to_quarantine");
  const [confirmed, setConfirmed] = useState(false);
  const [confirmError, setConfirmError] = useState<string | null>(null);
  const [sweeping, setSweeping] = useState(false);
  const [sweepError, setSweepError] = useState<string | null>(null);
  const [staleTokenError, setStaleTokenError] = useState(false);
  const [sweepReport, setSweepReport] = useState<OrphanSweepReport | null>(null);

  useEffect(() => {
    if (!open) return;
    setMaxDepthError(null);
    setMaxEntriesError(null);
    setScanError(null);
    setScanReport(null);
    setLastScanRequest({});
    setSweepMode("move_to_quarantine");
    setConfirmed(false);
    setConfirmError(null);
    setSweepError(null);
    setStaleTokenError(false);
    setSweepReport(null);
  }, [open]);

  useEffect(() => {
    if (staleTokenError) {
      rescanBtnRef.current?.focus();
    }
  }, [staleTokenError]);

  const runScan = async (overrideReq?: OrphanScanRequest) => {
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

    setScanning(true);
    try {
      const report = await transport.scanOrphans(req);
      setScanReport(report);
      setLastScanRequest(req);
      setConfirmed(false);
      setStaleTokenError(false);
    } catch (err) {
      setScanError(err instanceof Error ? err.message : "Orphan scan failed");
    } finally {
      setScanning(false);
    }
  };

  const handleScanSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    void runScan();
  };

  const handleSweepSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setSweepError(null);
    setConfirmError(null);

    if (!capabilities.canManageLifecycle || !transport.sweepOrphans) {
      setSweepError("Orphan sweeping requires Desktop UI or Admin access.");
      return;
    }
    if (!scanReport || staleTokenError) {
      return;
    }
    if (!confirmed) {
      setConfirmError("Confirm the file list and sweep mode before continuing.");
      confirmCheckboxRef.current?.focus();
      return;
    }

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
      setSweepReport(result);
      setScanReport(null);
      setConfirmed(false);
      onNotify?.(
        result.mode === "delete"
          ? `Deleted ${result.swept_count} orphan file(s)`
          : `Moved ${result.swept_count} orphan file(s) to quarantine`,
        "success",
      );
    } catch (err) {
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
      setSweeping(false);
    }
  };

  return (
    <ModalDialog
      open={open}
      labelledBy={titleId}
      onClose={onClose}
      cardClassName="modal-card modal-wide"
      cardTestId="orphan-sweeper-modal"
    >
      <div className="modal-header">
        <div>
          <h1 id={titleId} className="modal-title">
            Orphan File Sweeper
          </h1>
          <p className="muted-text">
            Scans approved download folders and staging for unowned files while refusing symlinks.
          </p>
        </div>
        <button
          type="button"
          className="btn-xs btn-ghost"
          onClick={onClose}
          aria-label="Close Orphan Sweeper"
        >
          ✕
        </button>
      </div>

      <div className="modal-body">
        {!capabilities.canManageLifecycle ? (
          <div role="alert" className="error-banner" data-testid="orphan-rbac-denied">
            Orphan file scanning and sweeping require Desktop UI or Admin access.
          </div>
        ) : (
          <>
            <form
              noValidate
              onSubmit={handleScanSubmit}
              className="lifecycle-form"
              data-testid="orphan-scan-form"
            >
              <div className="create-grid-two">
                <div className="field-label">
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

                <div className="field-label">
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

              <div className="lifecycle-actions-row">
                <button
                  type="submit"
                  className="btn-primary btn-compact"
                  disabled={scanning || !transport.scanOrphans}
                  data-testid="orphan-scan-btn"
                >
                  {scanning ? "Scanning..." : "Scan Approved Folders"}
                </button>
              </div>
            </form>

            {scanError && (
              <div role="alert" className="error-banner" data-testid="orphan-scan-error">
                {scanError}
              </div>
            )}

            {scanReport && (
              <div className="lifecycle-form" data-testid="orphan-scan-results">
                <div className="migration-summary-badges" data-testid="orphan-scan-summary">
                  <span className="badge badge-neutral" data-testid="orphan-entry-count">
                    {scanReport.entries.length} orphan file
                    {scanReport.entries.length === 1 ? "" : "s"}
                  </span>
                  <span className="badge badge-neutral" data-testid="orphan-total-bytes">
                    {formatBytes(scanReport.total_bytes)}
                  </span>
                  <span className="badge badge-neutral">
                    {scanReport.scanned_entries} scanned
                  </span>
                  <span className="badge badge-neutral" data-testid="orphan-confirmation-token">
                    Token {scanReport.confirmation_token.slice(0, 12)}
                  </span>
                  {scanReport.skipped_symlinks > 0 && (
                    <span className="badge badge-warn" data-testid="orphan-skipped-symlinks-badge">
                      Skipped {scanReport.skipped_symlinks} symlink
                      {scanReport.skipped_symlinks === 1 ? "" : "s"}
                    </span>
                  )}
                  {scanReport.truncated && (
                    <span className="badge badge-warn" data-testid="orphan-truncated-badge">
                      Truncated
                    </span>
                  )}
                </div>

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
                        <div key={`${idx}-${rawPath}`} className="migration-item-path" dir="ltr">
                          {safe.safeDisplayName}
                          {safe.bidiMarkers.length > 0 && (
                            <span className="badge badge-danger">BiDi</span>
                          )}
                        </div>
                      );
                    })}
                  </div>
                )}

                {scanReport.entries.length === 0 ? (
                  <p role="status" className="muted-text" data-testid="orphan-empty-notice">
                    No orphan files found in approved folders or staging directory.
                  </p>
                ) : (
                  <div className="migration-preview-table-wrap" data-testid="orphan-entries-list">
                    <table className="migration-preview-table">
                      <thead>
                        <tr>
                          <th>File</th>
                          <th>Root</th>
                          <th>Size</th>
                        </tr>
                      </thead>
                      <tbody>
                        {scanReport.entries.map((entry) => {
                          const relSafe = revealAndEscapeBidi(entry.rel_path);
                          const pathSafe = revealAndEscapeBidi(entry.path);
                          const rootSafe = revealAndEscapeBidi(entry.root);
                          const hasBidi =
                            relSafe.bidiMarkers.length > 0 ||
                            pathSafe.bidiMarkers.length > 0 ||
                            rootSafe.bidiMarkers.length > 0;
                          return (
                            <tr key={`${entry.root}:${entry.rel_path}`}>
                              <td>
                                <div className="migration-item-name" dir="ltr">
                                  {relSafe.safeDisplayName}{" "}
                                  {hasBidi && <span className="badge badge-danger">BiDi</span>}
                                </div>
                                <div className="migration-item-path muted-text" dir="ltr">
                                  {pathSafe.safeDisplayName}
                                </div>
                              </td>
                              <td className="migration-item-path" dir="ltr">
                                {rootSafe.safeDisplayName}
                              </td>
                              <td>{formatBytes(entry.size_bytes)}</td>
                            </tr>
                          );
                        })}
                      </tbody>
                    </table>
                  </div>
                )}

                {scanReport.entries.length > 0 && (
                  <form
                    noValidate
                    onSubmit={(e) => void handleSweepSubmit(e)}
                    className="lifecycle-form"
                    data-testid="orphan-sweep-form"
                  >
                    <fieldset className="create-format-fieldset">
                      <legend>Sweep Action</legend>
                      <div className="create-format-radios">
                        <label className="inline-check">
                          <input
                            type="radio"
                            name="sweep_mode"
                            value="move_to_quarantine"
                            checked={sweepMode === "move_to_quarantine"}
                            onChange={() => {
                              setSweepMode("move_to_quarantine");
                              setConfirmed(false);
                              setConfirmError(null);
                            }}
                            data-testid="orphan-mode-quarantine"
                          />
                          <span>Move to Quarantine (.diskrete-quarantine) — Recommended</span>
                        </label>
                        <label className="inline-check">
                          <input
                            type="radio"
                            name="sweep_mode"
                            value="delete"
                            checked={sweepMode === "delete"}
                            onChange={() => {
                              setSweepMode("delete");
                              setConfirmed(false);
                              setConfirmError(null);
                            }}
                            data-testid="orphan-mode-delete"
                          />
                          <span>Delete Permanently (cannot be undone)</span>
                        </label>
                      </div>
                    </fieldset>

                    {sweepMode === "delete" && (
                      <div role="status" className="warn-banner" data-testid="orphan-delete-warning">
                        Permanent deletion removes files directly without moving them to{" "}
                        <code>.diskrete-quarantine</code>.
                      </div>
                    )}

                    <div className="field-label">
                      <label className="inline-check" htmlFor={confirmId}>
                        <input
                          ref={confirmCheckboxRef}
                          id={confirmId}
                          name="confirm_sweep"
                          type="checkbox"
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
                        <span id={confirmErrId} className="field-error" data-testid="orphan-confirm-error">
                          {confirmError}
                        </span>
                      )}
                    </div>

                    {staleTokenError && (
                      <div role="alert" className="warn-banner" data-testid="orphan-stale-token-alert">
                        <div>
                          Files on disk or active torrents changed since this scan completed. No
                          files were modified; run a fresh scan before sweeping.
                        </div>
                        <div className="lifecycle-actions-row">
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
                    )}

                    {sweepError && (
                      <div role="alert" className="error-banner" data-testid="orphan-sweep-error">
                        {sweepError}
                      </div>
                    )}

                    <div className="lifecycle-actions-row">
                      <button
                        type="submit"
                        className={sweepMode === "delete" ? "btn-danger btn-compact" : "btn-primary btn-compact"}
                        disabled={sweeping || staleTokenError || !transport.sweepOrphans}
                        data-testid="orphan-sweep-submit-btn"
                      >
                        {sweeping
                          ? "Sweeping..."
                          : sweepMode === "delete"
                            ? "Delete Permanently"
                            : "Move to Quarantine"}
                      </button>
                    </div>
                  </form>
                )}
              </div>
            )}

            {sweepReport && (
              <div role="status" className="success-banner lifecycle-form" data-testid="orphan-sweep-result">
                <strong>
                  {sweepReport.mode === "delete" ? "Deleted" : "Quarantined"}{" "}
                  {sweepReport.swept_count} file{sweepReport.swept_count === 1 ? "" : "s"} (
                  {formatBytes(sweepReport.reclaimed_bytes)})
                </strong>
                {sweepReport.quarantined_paths.length > 0 && (
                  <div className="orphan-refused-list">
                    {sweepReport.quarantined_paths.map((qPath, idx) => (
                      <div key={`${idx}-${qPath}`} className="migration-item-path" dir="ltr">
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

      <div className="modal-footer">
        <button type="button" className="btn-compact" onClick={onClose}>
          Close
        </button>
      </div>
    </ModalDialog>
  );
};
