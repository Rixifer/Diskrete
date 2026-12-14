import "../styles/migration-wizard.css";
import React, { useEffect, useId, useMemo, useRef, useState } from "react";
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

const WIZARD_STEPS: ReadonlyArray<{ id: WizardStep; num: string; label: string }> = [
  { id: 1, num: "01", label: "Source" },
  { id: 2, num: "02", label: "Dry-Run Preview" },
  { id: 3, num: "03", label: "Import Summary" },
];

const SOURCE_CLIENT_OPTIONS: ReadonlyArray<{
  kind: MigrationSourceKind;
  title: string;
  subtitle: string;
}> = [
  {
    kind: "auto",
    title: "Auto-detect",
    subtitle: "Inspect folder for client state",
  },
  {
    kind: "qbittorrent",
    title: "qBittorrent",
    subtitle: "BT_backup & fastresume files",
  },
  {
    kind: "transmission",
    title: "Transmission",
    subtitle: "Torrents & resume metadata",
  },
];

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
    default:
      return String(action || "Unknown");
  }
}

function actionStatusClass(action: MigrationItemAction): string {
  switch (action) {
    case "import_ready":
      return "is-ready";
    case "import_missing_path":
      return "is-missing";
    case "already_exists":
      return "is-duplicate";
    case "skipped_error":
      return "is-skipped";
    default:
      return "is-skipped";
  }
}

const ActionStatusIcon: React.FC<{ action: MigrationItemAction }> = ({ action }) => {
  switch (action) {
    case "import_ready":
      return (
        <svg viewBox="0 0 16 16" fill="none" aria-hidden="true">
          <circle cx="8" cy="8" r="6.25" stroke="currentColor" strokeWidth="1.4" />
          <path
            d="M5.2 8.2L7.1 10.1L10.9 6.2"
            stroke="currentColor"
            strokeWidth="1.5"
            strokeLinecap="round"
            strokeLinejoin="round"
          />
        </svg>
      );
    case "import_missing_path":
      return (
        <svg viewBox="0 0 16 16" fill="none" aria-hidden="true">
          <path
            d="M8 2.4L14 13.2H2L8 2.4Z"
            stroke="currentColor"
            strokeWidth="1.4"
            strokeLinejoin="round"
          />
          <path d="M8 6.4V9.4" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" />
          <circle cx="8" cy="11.3" r="0.8" fill="currentColor" />
        </svg>
      );
    case "already_exists":
      return (
        <svg viewBox="0 0 16 16" fill="none" aria-hidden="true">
          <rect
            x="5.5"
            y="5.5"
            width="8"
            height="8"
            rx="1.8"
            stroke="currentColor"
            strokeWidth="1.4"
          />
          <path
            d="M10.5 5.5V4.2C10.5 3.2 9.7 2.5 8.8 2.5H4.2C3.2 2.5 2.5 3.2 2.5 4.2V8.8C2.5 9.7 3.2 10.5 4.2 10.5H5.5"
            stroke="currentColor"
            strokeWidth="1.4"
            strokeLinecap="round"
          />
        </svg>
      );
    case "skipped_error":
    default:
      return (
        <svg viewBox="0 0 16 16" fill="none" aria-hidden="true">
          <circle cx="8" cy="8" r="6.25" stroke="currentColor" strokeWidth="1.4" />
          <path
            d="M5.8 5.8L10.2 10.2M10.2 5.8L5.8 10.2"
            stroke="currentColor"
            strokeWidth="1.5"
            strokeLinecap="round"
          />
        </svg>
      );
  }
};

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

  const totalPreviewBytes = useMemo(() => {
    if (!plan) return 0;
    return plan.items.reduce((sum, item) => sum + (Number.isFinite(item.total_size) ? item.total_size : 0), 0);
  }, [plan]);

  return (
    <ModalDialog
      open={open}
      labelledBy={titleId}
      onClose={busy ? () => {} : onClose}
      closeOnBackdropClick={!busy}
      cardClassName="modal-card modal-wide migration-wizard-dialog"
      cardTestId="migration-wizard-dialog"
    >
      <div className="mw-header">
        <div className="mw-header-copy">
          <span className="mw-eyebrow">Zero-Rehash Import</span>
          <h1 id={titleId} className="mw-title">
            Migrate from qBittorrent or Transmission
          </h1>
        </div>
        <button
          type="button"
          className="modal-close-btn"
          onClick={onClose}
          disabled={busy}
          aria-label="Close"
          data-testid="migration-close-btn"
        >
          ×
        </button>
      </div>

      <nav aria-label="Migration steps" className="mw-steps-nav">
        <ol className="mw-steps">
          {WIZARD_STEPS.map((item) => {
            const isActive = step === item.id;
            const isDone = step > item.id;
            return (
              <li
                key={item.id}
                className={`mw-step ${isActive ? "is-active" : isDone ? "is-done" : ""}`}
                aria-current={isActive ? "step" : undefined}
              >
                <div className="mw-step-meta">
                  <span className="mw-step-num tabular-nums">{isDone ? "✓" : item.num}</span>
                  <span className="mw-step-label">{item.label}</span>
                </div>
                <div className="mw-step-track" aria-hidden="true">
                  <div className="mw-step-fill" />
                </div>
              </li>
            );
          })}
        </ol>
      </nav>

      {step === 1 && (
        <form onSubmit={handlePreviewSubmit} className="mw-step-shell">
          <div className="mw-scroll-body">
            {errorMsg && (
              <div role="alert" className="mw-alert-banner" data-testid="migration-error-banner">
                {errorMsg}
              </div>
            )}

            <div className="mw-step-head">
              <h2 ref={stepHeadingRef} tabIndex={-1} className="mw-step-heading">
                Choose client folder and options
              </h2>
              <p className="mw-step-sub">
                Read-only discovery. Existing client databases and payload files remain untouched.
              </p>
            </div>

            <fieldset className="mw-section-card mw-card-reveal">
              <legend className="mw-section-legend">Source client</legend>
              <div className="mw-client-grid">
                {SOURCE_CLIENT_OPTIONS.map((opt) => {
                  const inputId = `migration-source-${opt.kind}`;
                  const isSelected = sourceKind === opt.kind;
                  return (
                    <label
                      key={opt.kind}
                      htmlFor={inputId}
                      className={`mw-client-card ${isSelected ? "is-selected" : ""}`}
                    >
                      <div className="mw-client-copy">
                        <span className="mw-client-title">{opt.title}</span>
                        <span className="mw-client-sub">{opt.subtitle}</span>
                      </div>
                      <input
                        id={inputId}
                        type="radio"
                        name="migration-source-kind"
                        value={opt.kind}
                        checked={isSelected}
                        onChange={() => setSourceKind(opt.kind)}
                        className="mw-radio-input"
                        data-testid={`migration-radio-${opt.kind}`}
                      />
                    </label>
                  );
                })}
              </div>
            </fieldset>

            <div className="mw-path-well mw-card-reveal mw-delay-1">
              <div className="mw-path-meta">
                <span className="mw-path-eyebrow">Selected source folder</span>
                <code
                  className={`mw-path-display ${sourceDir ? "" : "is-empty"}`}
                  dir="ltr"
                  data-testid="migration-source-path"
                >
                  {sourceDir ? revealAndEscapeBidi(sourceDir).safeDisplayName : "No folder selected"}
                </code>
              </div>
              <button
                type="button"
                className="btn-compact mw-pick-btn"
                onClick={() => void handlePickSource()}
                disabled={busy}
                data-testid="migration-pick-source-btn"
              >
                Choose Source Folder...
              </button>
            </div>

            <fieldset className="mw-section-card mw-card-reveal mw-delay-2">
              <legend className="mw-section-legend">Path prefix remaps (optional)</legend>
              <div className="mw-section-head">
                <p className="mw-section-desc">
                  Rewrite save locations when moving from Docker volumes, NAS mounts, or another OS.
                </p>
                <button
                  type="button"
                  className="btn-xs"
                  onClick={addRemapRow}
                  data-testid="migration-add-remap-btn"
                >
                  + Add Path Remap
                </button>
              </div>
              {pathRemaps.length > 0 && (
                <div className="mw-remap-list">
                  {pathRemaps.map((rule, idx) => {
                    const fromId = `migration-remap-from-${idx}`;
                    const toId = `migration-remap-to-${idx}`;
                    return (
                      <div key={idx} className="mw-remap-row">
                        <div className="mw-remap-field">
                          <label htmlFor={fromId}>Old prefix</label>
                          <input
                            id={fromId}
                            type="text"
                            dir="ltr"
                            value={rule.from_prefix}
                            placeholder="/downloads"
                            spellCheck={false}
                            autoCorrect="off"
                            autoCapitalize="none"
                            onChange={(e) => updateRemapRow(idx, "from_prefix", e.target.value)}
                            data-testid={`migration-remap-from-${idx}`}
                          />
                        </div>
                        <span className="mw-remap-arrow" aria-hidden="true">
                          →
                        </span>
                        <div className="mw-remap-field">
                          <label htmlFor={toId}>New prefix</label>
                          <input
                            id={toId}
                            type="text"
                            dir="ltr"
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
                          className="btn-xs btn-ghost mw-remap-remove"
                          onClick={() => removeRemapRow(idx)}
                          data-testid={`migration-remap-remove-${idx}`}
                        >
                          Remove
                        </button>
                      </div>
                    );
                  })}
                </div>
              )}
            </fieldset>

            <fieldset className="mw-section-card mw-card-reveal mw-delay-3">
              <legend className="mw-section-legend">Verification &amp; import safeguards</legend>
              <div className="mw-check-grid">
                <label htmlFor="migration-trust-bitfield" className="mw-check-label">
                  <input
                    id="migration-trust-bitfield"
                    type="checkbox"
                    checked={trustBitfield}
                    onChange={(e) => setTrustBitfield(e.target.checked)}
                    className="mw-check-input"
                    data-testid="migration-trust-bitfield"
                  />
                  <span>Trust fastresume piece bitfields (Zero-Rehash Fast Import)</span>
                </label>
                <label htmlFor="migration-lazy-verify" className="mw-check-label">
                  <input
                    id="migration-lazy-verify"
                    type="checkbox"
                    checked={lazyVerify}
                    onChange={(e) => setLazyVerify(e.target.checked)}
                    className="mw-check-input"
                    data-testid="migration-lazy-verify"
                  />
                  <span>Lazy verify each piece on disk before its first upload</span>
                </label>
                <label htmlFor="migration-force-paused" className="mw-check-label">
                  <input
                    id="migration-force-paused"
                    type="checkbox"
                    checked={forcePaused}
                    onChange={(e) => setForcePaused(e.target.checked)}
                    className="mw-check-input"
                    data-testid="migration-force-paused"
                  />
                  <span>Import all torrents paused</span>
                </label>
                <label htmlFor="migration-skip-missing" className="mw-check-label">
                  <input
                    id="migration-skip-missing"
                    type="checkbox"
                    checked={skipMissingPaths}
                    onChange={(e) => setSkipMissingPaths(e.target.checked)}
                    className="mw-check-input"
                    data-testid="migration-skip-missing"
                  />
                  <span>Skip entries whose destination folder is missing</span>
                </label>
              </div>
            </fieldset>
          </div>

          <div className="mw-footer">
            <div className="mw-footer-left">
              <span className="mw-footer-note">
                {sourceDir ? formatSourceKindLabel(sourceKind) : "Select a source folder to scan"}
              </span>
            </div>
            <div className="mw-footer-actions">
              <button
                type="button"
                className="btn-compact"
                onClick={onClose}
                disabled={busy}
              >
                Cancel
              </button>
              <button
                type="submit"
                className="btn-primary"
                disabled={busy}
                data-testid="migration-preview-submit-btn"
              >
                {busy ? "Scanning Read-Only..." : "Preview Import"}
              </button>
            </div>
          </div>
        </form>
      )}

      {step === 2 && plan && (
        <form onSubmit={handleExecuteSubmit} className="mw-step-shell">
          <div className="mw-scroll-body">
            {errorMsg && (
              <div role="alert" className="mw-alert-banner" data-testid="migration-error-banner">
                {errorMsg}
              </div>
            )}

            <div className="mw-step-head">
              <h2 ref={stepHeadingRef} tabIndex={-1} className="mw-step-heading">
                Dry-run preview ({formatSourceKindLabel(plan.detected_kind)})
              </h2>
              <p className="mw-step-sub">
                Inspect discovered transfers, piece counts, and destination folders before importing.
              </p>
            </div>

            <div className="mw-summary-strip mw-card-reveal" data-testid="migration-preview-badges">
              <span className="mw-metric-item">
                <span>Total:{" "}</span>
                <strong className="tabular-nums">{plan.total_found}</strong>
              </span>
              <span className="mw-metric-item is-ok">
                <span>Ready:{" "}</span>
                <strong className="tabular-nums">{plan.ready_count}</strong>
              </span>
              <span className={`mw-metric-item ${plan.missing_path_count > 0 ? "is-warn" : ""}`}>
                <span>Missing Path:{" "}</span>
                <strong className="tabular-nums">{plan.missing_path_count}</strong>
              </span>
              <span className={`mw-metric-item ${plan.already_exists_count > 0 ? "is-slate" : ""}`}>
                <span>Already Added:{" "}</span>
                <strong className="tabular-nums">{plan.already_exists_count}</strong>
              </span>
              {plan.error_count > 0 && (
                <span className="mw-metric-item is-crimson">
                  <span>Errors:{" "}</span>
                  <strong className="tabular-nums">{plan.error_count}</strong>
                </span>
              )}
              {plan.private_count > 0 && (
                <span className="mw-metric-item is-gold">
                  <span>Private (BEP 27):{" "}</span>
                  <strong className="tabular-nums">{plan.private_count}</strong>
                </span>
              )}
              <span className="mw-metric-item">
                <span>Payload:{" "}</span>
                <strong className="tabular-nums">{formatBytes(totalPreviewBytes)}</strong>
              </span>
            </div>

            <label
              htmlFor="migration-authorize-roots"
              className="mw-approval-row mw-card-reveal mw-delay-1"
            >
              <input
                id="migration-authorize-roots"
                type="checkbox"
                checked={authorizeRoots}
                onChange={(e) => setAuthorizeRoots(e.target.checked)}
                className="mw-check-input"
                data-testid="migration-authorize-roots"
              />
              <span>
                Approve existing destination save folders (
                <span className="tabular-nums">{plan.unique_save_roots.length}</span>) automatically
              </span>
            </label>

            {plan.items.length === 0 ? (
              <div className="mw-empty-state">No torrents were found in this folder.</div>
            ) : (
              <div
                className="mw-table-wrap mw-card-reveal mw-delay-2"
                role="region"
                aria-label="Dry-run migration preview"
                tabIndex={0}
              >
                {plan.items.length > MAX_PREVIEW_ROWS && (
                  <p className="mw-table-truncation tabular-nums">
                    Showing first {MAX_PREVIEW_ROWS} of {plan.items.length} discovered torrents.
                  </p>
                )}
                <table className="mw-preview-table" data-testid="migration-preview-table">
                  <thead>
                    <tr>
                      <th scope="col">Torrent</th>
                      <th scope="col" className="mw-col-num">
                        Pieces
                      </th>
                      <th scope="col" className="mw-col-num">
                        Size
                      </th>
                      <th scope="col">Destination</th>
                      <th scope="col" className="mw-col-status">
                        Status
                      </th>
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
                            <div className="mw-item-name" dir="ltr">
                              {safeName}
                            </div>
                            {(safeCat || item.is_private) && (
                              <div className="mw-item-meta">
                                {safeCat && <span dir="ltr">{safeCat}</span>}
                                {safeCat && item.is_private && <span aria-hidden="true">·</span>}
                                {item.is_private && (
                                  <span className="mw-meta-private">Private</span>
                                )}
                              </div>
                            )}
                            {item.error && (
                              <div className="mw-item-err" dir="ltr">
                                {revealAndEscapeBidi(item.error).safeDisplayName}
                              </div>
                            )}
                            {!item.error && item.warnings.length > 0 && (
                              <div className="mw-item-warn" dir="ltr">
                                {revealAndEscapeBidi(item.warnings[0] ?? "").safeDisplayName}
                              </div>
                            )}
                          </td>
                          <td className="mw-col-num tabular-nums">
                            {item.have_pieces}/{item.piece_count}
                          </td>
                          <td className="mw-col-num tabular-nums">{formatBytes(item.total_size)}</td>
                          <td className="mw-item-path" dir="ltr">
                            {safeDest || "Not set"}
                          </td>
                          <td className="mw-col-status">
                            <span className={`mw-status-text ${actionStatusClass(item.action)}`}>
                              <ActionStatusIcon action={item.action} />
                              <span>{formatActionLabel(item.action)}</span>
                            </span>
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}
          </div>

          <div className="mw-footer">
            <div className="mw-footer-left">
              <button
                type="button"
                className="btn-compact"
                onClick={() => setStep(1)}
                disabled={busy}
                data-testid="migration-back-btn"
              >
                Back
              </button>
            </div>
            <div className="mw-footer-actions">
              <button
                type="button"
                className="btn-compact"
                onClick={onClose}
                disabled={busy}
              >
                Cancel
              </button>
              <button
                type="submit"
                className="btn-primary"
                disabled={busy || (plan.ready_count === 0 && plan.missing_path_count === 0)}
                data-testid="migration-execute-btn"
              >
                {busy ? "Importing..." : "Execute Migration"}
              </button>
            </div>
          </div>
        </form>
      )}

      {step === 3 && report && (
        <div className="mw-step-shell" role="status" data-testid="migration-report-panel">
          <div className="mw-scroll-body">
            {errorMsg && (
              <div role="alert" className="mw-alert-banner" data-testid="migration-error-banner">
                {errorMsg}
              </div>
            )}

            <div className="mw-step-head">
              <h2 ref={stepHeadingRef} tabIndex={-1} className="mw-step-heading">
                Migration complete
              </h2>
              <p className="mw-step-sub">
                Imported state has been merged into Diskrete with lazy verification guards active.
              </p>
            </div>

            <div className="mw-report-grid mw-card-reveal">
              <div className="mw-report-tile is-ok">
                <span className="mw-report-label">Imported:{" "}</span>
                <strong className="mw-report-value tabular-nums">{report.imported_count}</strong>
              </div>
              <div className="mw-report-tile is-slate">
                <span className="mw-report-label">Duplicates skipped:{" "}</span>
                <strong className="mw-report-value tabular-nums">
                  {report.skipped_duplicates}
                </strong>
              </div>
              <div className="mw-report-tile">
                <span className="mw-report-label">Categories merged:{" "}</span>
                <strong className="mw-report-value tabular-nums">{report.categories_merged}</strong>
              </div>
              <div className="mw-report-tile is-gold">
                <span className="mw-report-label">Lazy-verify pieces protected:{" "}</span>
                <strong className="mw-report-value tabular-nums">
                  {report.total_lazy_verify_pieces}
                </strong>
              </div>
            </div>

            {report.paused_missing_count > 0 && (
              <div className="mw-notice-banner mw-card-reveal mw-delay-1">
                <span className="tabular-nums">{report.paused_missing_count}</span> torrent(s) had
                missing paths and were imported paused.
              </div>
            )}

            {report.errors.length > 0 && (
              <div className="mw-alert-banner mw-card-reveal mw-delay-2">
                {report.errors.slice(0, 5).map((err, i) => (
                  <div key={i} dir="ltr">
                    {revealAndEscapeBidi(err).safeDisplayName}
                  </div>
                ))}
              </div>
            )}
          </div>

          <div className="mw-footer">
            <div className="mw-footer-left">
              <span className="mw-footer-note tabular-nums">
                {report.total_scanned} entries scanned
              </span>
            </div>
            <div className="mw-footer-actions">
              <button
                type="button"
                className="btn-primary"
                onClick={onClose}
                data-testid="migration-done-btn"
              >
                Done
              </button>
            </div>
          </div>
        </div>
      )}
    </ModalDialog>
  );
};
