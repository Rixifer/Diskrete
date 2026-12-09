import React, { useEffect, useId, useRef, useState } from "react";
import { revealAndEscapeBidi } from "../security/filenameSafety";
import type { ControlTransport } from "../transport/ControlTransport";
import type {
  MigrationExecutionReport,
  MigrationItemAction,
  MigrationPlanSummary,
  MigrationSourceKind,
  PathRemapRule,
} from "../types/api";
import { formatBytes } from "../utils/format";
import { ModalDialog } from "./ModalDialog";

const MAX_PREVIEW_ROWS = 200;

export interface MigrationWizardProps {
  open: boolean;
  transport: ControlTransport;
  onCompleted: (report: MigrationExecutionReport) => Promise<void> | void;
  onClose: () => void;
}

type WizardStep = 1 | 2 | 3;

function formatSourceKindLabel(kind: MigrationSourceKind): string {
  switch (kind) {
    case "qbittorrent":
      return "qBittorrent";
    case "transmission":
      return "Transmission";
    case "auto":
      return "Auto-detect";
  }
}

function formatActionLabel(action: MigrationItemAction): string {
  switch (action) {
    case "import_ready":
      return "Ready";
    case "import_missing_path":
      return "Missing Path";
    case "already_exists":
      return "Duplicate";
    case "skipped_error":
      return "Skipped";
  }
}

export const MigrationWizard: React.FC<MigrationWizardProps> = ({
  open,
  transport,
  onCompleted,
  onClose,
}) => {
  const titleId = useId();
  const stepHeadingRef = useRef<HTMLHeadingElement | null>(null);

  const [step, setStep] = useState<WizardStep>(1);
  const [sourceKind, setSourceKind] = useState<MigrationSourceKind>("auto");
  const [sourceDir, setSourceDir] = useState("");
  const [pathRemaps, setPathRemaps] = useState<PathRemapRule[]>([]);
  const [trustBitfield, setTrustBitfield] = useState(true);
  const [lazyVerify, setLazyVerify] = useState(true);
  const [forcePaused, setForcePaused] = useState(false);
  const [skipMissingPaths, setSkipMissingPaths] = useState(false);
  const [authorizeRoots, setAuthorizeRoots] = useState(true);

  const [busy, setBusy] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [plan, setPlan] = useState<MigrationPlanSummary | null>(null);
  const [report, setReport] = useState<MigrationExecutionReport | null>(null);

  useEffect(() => {
    if (open) {
      setStep(1);
      setErrorMsg(null);
      setPlan(null);
      setReport(null);
    }
  }, [open]);

  useEffect(() => {
    if (open && stepHeadingRef.current) {
      stepHeadingRef.current.focus();
    }
  }, [open, step]);

  const scanOptions = {
    source_kind: sourceKind,
    path_remaps: pathRemaps.filter(
      (r) => r.from_prefix.trim() !== "" && r.to_prefix.trim() !== "",
    ),
    trust_fastresume_bitfield: trustBitfield,
    lazy_verify_before_upload: lazyVerify,
    force_paused: forcePaused,
    skip_missing_paths: skipMissingPaths,
  };

  const handlePickSource = async () => {
    if (!transport.pickImportSource) {
      setErrorMsg("Folder picker requires the Desktop IPC runtime.");
      return;
    }
    setErrorMsg(null);
    try {
      const picked = await transport.pickImportSource(sourceKind);
      if (picked) {
        setSourceDir(picked);
      }
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    }
  };

  const handlePreviewSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!sourceDir.trim()) {
      setErrorMsg("Please choose a qBittorrent or Transmission source folder first.");
      return;
    }
    if (!transport.previewMigration) {
      setErrorMsg("Migration preview requires the Desktop IPC runtime.");
      return;
    }
    setBusy(true);
    setErrorMsg(null);
    try {
      const summary = await transport.previewMigration(sourceDir.trim(), scanOptions);
      setPlan(summary);
      setStep(2);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleExecuteSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!plan || !transport.executeMigration || busy) return;
    setBusy(true);
    setErrorMsg(null);
    try {
      const execReport = await transport.executeMigration(
        sourceDir.trim(),
        scanOptions,
        authorizeRoots,
      );
      setReport(execReport);
      setStep(3);
      await Promise.resolve(onCompleted(execReport));
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  const addRemapRow = () => {
    setPathRemaps((prev) => [...prev, { from_prefix: "", to_prefix: "" }]);
  };

  const updateRemapRow = (idx: number, field: keyof PathRemapRule, value: string) => {
    setPathRemaps((prev) => prev.map((row, i) => (i === idx ? { ...row, [field]: value } : row)));
  };

  const removeRemapRow = (idx: number) => {
    setPathRemaps((prev) => prev.filter((_, i) => i !== idx));
  };

  const visibleItems = plan ? plan.items.slice(0, MAX_PREVIEW_ROWS) : [];

  return (
    <ModalDialog
      open={open}
      labelledBy={titleId}
      onClose={busy ? () => {} : onClose}
      closeOnBackdropClick={!busy}
      cardClassName="modal-card modal-wide"
      cardTestId="migration-wizard-dialog"
    >
      <div className="wizard-header">
        <div>
          <span className="eyebrow">Zero-Rehash Import</span>
          <h1 id={titleId} className="wizard-title">
            Migrate from qBittorrent or Transmission
          </h1>
        </div>
        <button
          type="button"
          className="btn-xs btn-ghost"
          onClick={onClose}
          disabled={busy}
          data-testid="migration-close-btn"
        >
          Close
        </button>
      </div>

      <nav aria-label="Migration steps" className="migration-steps-nav">
        <ol className="migration-steps">
          <li
            className={`migration-step ${step === 1 ? "is-active" : step > 1 ? "is-done" : ""}`}
            aria-current={step === 1 ? "step" : undefined}
          >
            1. Source &amp; Path Remapping
          </li>
          <li
            className={`migration-step ${step === 2 ? "is-active" : step > 2 ? "is-done" : ""}`}
            aria-current={step === 2 ? "step" : undefined}
          >
            2. Dry-Run Diff Preview
          </li>
          <li
            className={`migration-step ${step === 3 ? "is-active" : ""}`}
            aria-current={step === 3 ? "step" : undefined}
          >
            3. Import Summary
          </li>
        </ol>
      </nav>

      {errorMsg && (
        <div role="alert" className="warn-banner" data-testid="migration-error-banner">
          {errorMsg}
        </div>
      )}

      {step === 1 && (
        <form onSubmit={handlePreviewSubmit} className="migration-step-body">
          <h2 ref={stepHeadingRef} tabIndex={-1} className="migration-step-heading">
            Choose client folder and options
          </h2>

          <fieldset className="migration-fieldset">
            <legend>Source client</legend>
            <div className="migration-radio-group">
              {(["auto", "qbittorrent", "transmission"] as MigrationSourceKind[]).map((kind) => {
                const inputId = `migration-source-${kind}`;
                return (
                  <label key={kind} htmlFor={inputId} className="migration-radio-label">
                    <input
                      id={inputId}
                      type="radio"
                      name="migration-source-kind"
                      value={kind}
                      checked={sourceKind === kind}
                      onChange={() => setSourceKind(kind)}
                      data-testid={`migration-radio-${kind}`}
                    />
                    <span>{formatSourceKindLabel(kind)}</span>
                  </label>
                );
              })}
            </div>
          </fieldset>

          <div className="migration-source-picker">
            <div className="migration-source-meta">
              <span className="setting-label">Selected source folder</span>
              <code className="migration-path-display" data-testid="migration-source-path">
                {sourceDir ? revealAndEscapeBidi(sourceDir).safeDisplayName : "No folder selected"}
              </code>
            </div>
            <button
              type="button"
              className="btn-xs btn-primary"
              onClick={() => void handlePickSource()}
              disabled={busy}
              data-testid="migration-pick-source-btn"
            >
              Choose Source Folder...
            </button>
          </div>

          <fieldset className="migration-fieldset">
            <legend>Path prefix remaps (optional)</legend>
            <p className="setting-desc">
              Rewrite save locations when moving from Docker volumes, NAS mounts, or another OS.
            </p>
            {pathRemaps.map((rule, idx) => {
              const fromId = `migration-remap-from-${idx}`;
              const toId = `migration-remap-to-${idx}`;
              return (
                <div key={idx} className="migration-remap-row">
                  <div className="migration-remap-field">
                    <label htmlFor={fromId}>Old prefix</label>
                    <input
                      id={fromId}
                      type="text"
                      value={rule.from_prefix}
                      placeholder="/downloads"
                      spellCheck={false}
                      autoCorrect="off"
                      autoCapitalize="none"
                      onChange={(e) => updateRemapRow(idx, "from_prefix", e.target.value)}
                      data-testid={`migration-remap-from-${idx}`}
                    />
                  </div>
                  <div className="migration-remap-field">
                    <label htmlFor={toId}>New prefix</label>
                    <input
                      id={toId}
                      type="text"
                      value={rule.to_prefix}
                      placeholder="/mnt/media"
                      spellCheck={false}
                      autoCorrect="off"
                      autoCapitalize="none"
                      onChange={(e) => updateRemapRow(idx, "to_prefix", e.target.value)}
                      data-testid={`migration-remap-to-${idx}`}
                    />
                  </div>
                  <button
                    type="button"
                    className="btn-xs btn-ghost"
                    onClick={() => removeRemapRow(idx)}
                    data-testid={`migration-remap-remove-${idx}`}
                  >
                    Remove
                  </button>
                </div>
              );
            })}
            <button
              type="button"
              className="btn-xs"
              onClick={addRemapRow}
              data-testid="migration-add-remap-btn"
            >
              + Add Path Remap
            </button>
          </fieldset>

          <fieldset className="migration-fieldset">
            <legend>Verification &amp; import safeguards</legend>
            <label htmlFor="migration-trust-bitfield" className="migration-check-label">
              <input
                id="migration-trust-bitfield"
                type="checkbox"
                checked={trustBitfield}
                onChange={(e) => setTrustBitfield(e.target.checked)}
                data-testid="migration-trust-bitfield"
              />
              <span>Trust fastresume piece bitfields (Zero-Rehash Fast Import)</span>
            </label>
            <label htmlFor="migration-lazy-verify" className="migration-check-label">
              <input
                id="migration-lazy-verify"
                type="checkbox"
                checked={lazyVerify}
                onChange={(e) => setLazyVerify(e.target.checked)}
                data-testid="migration-lazy-verify"
              />
              <span>Lazy verify each piece on disk before its first upload</span>
            </label>
            <label htmlFor="migration-force-paused" className="migration-check-label">
              <input
                id="migration-force-paused"
                type="checkbox"
                checked={forcePaused}
                onChange={(e) => setForcePaused(e.target.checked)}
                data-testid="migration-force-paused"
              />
              <span>Import all torrents paused</span>
            </label>
            <label htmlFor="migration-skip-missing" className="migration-check-label">
              <input
                id="migration-skip-missing"
                type="checkbox"
                checked={skipMissingPaths}
                onChange={(e) => setSkipMissingPaths(e.target.checked)}
                data-testid="migration-skip-missing"
              />
              <span>Skip entries whose destination folder is missing</span>
            </label>
          </fieldset>

          <div className="modal-actions">
            <button type="button" className="btn-xs btn-ghost" onClick={onClose} disabled={busy}>
              Cancel
            </button>
            <button
              type="submit"
              className="btn-xs btn-primary"
              disabled={busy}
              data-testid="migration-preview-submit-btn"
            >
              {busy ? "Scanning Read-Only..." : "Preview Migration Diff"}
            </button>
          </div>
        </form>
      )}

      {step === 2 && plan && (
        <form onSubmit={handleExecuteSubmit} className="migration-step-body">
          <h2 ref={stepHeadingRef} tabIndex={-1} className="migration-step-heading">
            Dry-run preview ({formatSourceKindLabel(plan.detected_kind)})
          </h2>

          <div className="migration-summary-badges" data-testid="migration-preview-badges">
            <span className="pill-badge">Total: {plan.total_found}</span>
            <span className="pill-badge badge-pass">Ready: {plan.ready_count}</span>
            <span className="pill-badge badge-warn">Missing Path: {plan.missing_path_count}</span>
            <span className="pill-badge">Already Added: {plan.already_exists_count}</span>
            {plan.error_count > 0 && (
              <span className="pill-badge badge-danger">Errors: {plan.error_count}</span>
            )}
            {plan.private_count > 0 && (
              <span className="pill-badge">Private (BEP 27): {plan.private_count}</span>
            )}
          </div>

          <label htmlFor="migration-authorize-roots" className="migration-check-label">
            <input
              id="migration-authorize-roots"
              type="checkbox"
              checked={authorizeRoots}
              onChange={(e) => setAuthorizeRoots(e.target.checked)}
              data-testid="migration-authorize-roots"
            />
            <span>
              Approve existing destination save folders ({plan.unique_save_roots.length})
              automatically
            </span>
          </label>

          {plan.items.length === 0 ? (
            <div className="empty-state">No torrents were found in this folder.</div>
          ) : (
            <div className="migration-preview-table-wrap">
              {plan.items.length > MAX_PREVIEW_ROWS && (
                <p className="setting-desc">
                  Showing first {MAX_PREVIEW_ROWS} of {plan.items.length} discovered torrents.
                </p>
              )}
              <table className="migration-preview-table" data-testid="migration-preview-table">
                <thead>
                  <tr>
                    <th scope="col">Torrent</th>
                    <th scope="col">Pieces</th>
                    <th scope="col">Size</th>
                    <th scope="col">Destination</th>
                    <th scope="col">Status</th>
                  </tr>
                </thead>
                <tbody>
                  {visibleItems.map((item) => {
                    const safeName = revealAndEscapeBidi(item.name).safeDisplayName;
                    const safeDest = revealAndEscapeBidi(
                      item.remapped_save_path || item.original_save_path,
                    ).safeDisplayName;
                    const safeCat = item.category
                      ? revealAndEscapeBidi(item.category).safeDisplayName
                      : null;
                    return (
                      <tr key={item.index} data-testid={`migration-preview-row-${item.index}`}>
                        <td>
                          <div className="migration-item-name">{safeName}</div>
                          {safeCat && <span className="mini-badge">{safeCat}</span>}
                          {item.is_private && <span className="mini-badge">Private</span>}
                          {item.error && (
                            <div className="migration-item-err">
                              {revealAndEscapeBidi(item.error).safeDisplayName}
                            </div>
                          )}
                        </td>
                        <td>
                          {item.have_pieces}/{item.piece_count}
                        </td>
                        <td>{formatBytes(item.total_size)}</td>
                        <td className="migration-item-path">{safeDest || "—"}</td>
                        <td>
                          <span className="mini-badge">{formatActionLabel(item.action)}</span>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}

          <div className="modal-actions">
            <button
              type="button"
              className="btn-xs btn-ghost"
              onClick={() => setStep(1)}
              disabled={busy}
              data-testid="migration-back-btn"
            >
              Back
            </button>
            <button
              type="submit"
              className="btn-xs btn-primary"
              disabled={busy || (plan.ready_count === 0 && plan.missing_path_count === 0)}
              data-testid="migration-execute-btn"
            >
              {busy ? "Importing..." : "Import Torrents"}
            </button>
          </div>
        </form>
      )}

      {step === 3 && report && (
        <div className="migration-step-body" role="status" data-testid="migration-report-panel">
          <h2 ref={stepHeadingRef} tabIndex={-1} className="migration-step-heading">
            Migration complete
          </h2>
          <div className="migration-summary-badges">
            <span className="pill-badge badge-pass">Imported: {report.imported_count}</span>
            <span className="pill-badge">Duplicates skipped: {report.skipped_duplicates}</span>
            <span className="pill-badge">Categories merged: {report.categories_merged}</span>
            <span className="pill-badge">
              Lazy-verify pieces protected: {report.total_lazy_verify_pieces}
            </span>
          </div>
          {report.paused_missing_count > 0 && (
            <p className="setting-desc">
              {report.paused_missing_count} torrent(s) had missing paths and were imported paused.
            </p>
          )}
          {report.errors.length > 0 && (
            <div className="warn-banner">
              {report.errors.slice(0, 5).map((err, i) => (
                <div key={i}>{revealAndEscapeBidi(err).safeDisplayName}</div>
              ))}
            </div>
          )}
          <div className="modal-actions">
            <button
              type="button"
              className="btn-xs btn-primary"
              onClick={onClose}
              data-testid="migration-done-btn"
            >
              Done
            </button>
          </div>
        </div>
      )}
    </ModalDialog>
  );
};
