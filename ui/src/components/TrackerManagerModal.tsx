import React, { useEffect, useId, useRef, useState } from "react";
import type { RbacCapabilities } from "../security/rbac";
import type { ControlTransport } from "../transport/ControlTransport";
import type {
  ShareLimitAction,
  ShareLimitMode,
  TrackerBatchEditReport,
  TrackerBatchOperation,
  TrackerDomainPolicy,
  TrackerDomainSummaryEntry,
} from "../types/api";
import { ModalDialog } from "./ModalDialog";

export interface TrackerManagerModalProps {
  open: boolean;
  transport: ControlTransport;
  capabilities: RbacCapabilities;
  initialDomainFilter?: string;
  onUpdated?: () => void;
  onNotify?: (message: string, tone?: "info" | "success" | "warn") => void;
  onClose: () => void;
}

type TrackerModalTab = "summary" | "batch" | "policies";
type BatchOpKind = "swap_domain" | "rotate_passkey" | "remove_domain";

export const TrackerManagerModal: React.FC<TrackerManagerModalProps> = ({
  open,
  transport,
  capabilities,
  initialDomainFilter = "",
  onUpdated,
  onNotify,
  onClose,
}) => {
  const titleId = useId();
  const fromDomainId = useId();
  const fromDomainErrId = useId();
  const toDomainId = useId();
  const toDomainErrId = useId();
  const passkeyDomainId = useId();
  const newPasskeyId = useId();
  const newPasskeyErrId = useId();
  const removeDomainId = useId();
  const removeDomainErrId = useId();
  const policyDomainId = useId();
  const policyDomainErrId = useId();
  const policyRatioId = useId();
  const policySeedMinsId = useId();
  const policyDlKibId = useId();
  const policyUlKibId = useId();

  const fromDomainRef = useRef<HTMLInputElement | null>(null);
  const toDomainRef = useRef<HTMLInputElement | null>(null);
  const newPasskeyRef = useRef<HTMLInputElement | null>(null);
  const removeDomainRef = useRef<HTMLInputElement | null>(null);
  const policyDomainRef = useRef<HTMLInputElement | null>(null);

  const [tab, setTab] = useState<TrackerModalTab>("summary");
  const [summaryLoading, setSummaryLoading] = useState(false);
  const [summaryError, setSummaryError] = useState<string | null>(null);
  const [domains, setDomains] = useState<TrackerDomainSummaryEntry[]>([]);
  const [policies, setPolicies] = useState<TrackerDomainPolicy[]>([]);

  const [opKind, setOpKind] = useState<BatchOpKind>("swap_domain");
  const [fromDomain, setFromDomain] = useState(initialDomainFilter);
  const [toDomain, setToDomain] = useState("");
  const [passkeyDomain, setPasskeyDomain] = useState(initialDomainFilter);
  const [newPasskey, setNewPasskey] = useState("");
  const [showPasskey, setShowPasskey] = useState(false);
  const [removeDomain, setRemoveDomain] = useState(initialDomainFilter);
  const [unregisteredOnly, setUnregisteredOnly] = useState(false);

  const [batchFieldErrors, setBatchFieldErrors] = useState<Record<string, string>>({});
  const [batchSubmitting, setBatchSubmitting] = useState(false);
  const [batchError, setBatchError] = useState<string | null>(null);
  const [previewReport, setPreviewReport] = useState<TrackerBatchEditReport | null>(null);

  const [policyDomain, setPolicyDomain] = useState(initialDomainFilter);
  const [policyRatio, setPolicyRatio] = useState("");
  const [policySeedMins, setPolicySeedMins] = useState("");
  const [policyDlKib, setPolicyDlKib] = useState("");
  const [policyUlKib, setPolicyUlKib] = useState("");
  const [policyMode, setPolicyMode] = useState<ShareLimitMode>("match_any");
  const [policyAction, setPolicyAction] = useState<ShareLimitAction>("pause");
  const [applyExisting, setApplyExisting] = useState(true);
  const [policyError, setPolicyError] = useState<string | null>(null);
  const [policyDomainError, setPolicyDomainError] = useState<string | null>(null);
  const [policySaving, setPolicySaving] = useState(false);

  const refreshData = async () => {
    if (!transport.getTrackerSummary && !transport.getTrackerPolicies) return;
    setSummaryLoading(true);
    setSummaryError(null);
    try {
      const [sumResp, polResp] = await Promise.all([
        transport.getTrackerSummary ? transport.getTrackerSummary() : Promise.resolve({ domains: [] }),
        transport.getTrackerPolicies
          ? transport.getTrackerPolicies()
          : Promise.resolve({ policies: [], applied_torrents: 0 }),
      ]);
      setDomains(sumResp.domains);
      setPolicies(polResp.policies);
    } catch (err: unknown) {
      setSummaryError(err instanceof Error ? err.message : "Failed to load tracker summary");
    } finally {
      setSummaryLoading(false);
    }
  };

  useEffect(() => {
    if (!open) return;
    setPreviewReport(null);
    setBatchError(null);
    setBatchFieldErrors({});
    setPolicyError(null);
    setPolicyDomainError(null);
    void refreshData();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open]);

  const validateAndBuildBatchOperation = (): {
    op: TrackerBatchOperation;
    domainFilter: string | null;
  } | null => {
    const errs: Record<string, string> = {};
    let firstBad: HTMLElement | null = null;

    if (opKind === "swap_domain") {
      const cleanFrom = fromDomain.trim();
      const cleanTo = toDomain.trim();
      if (!cleanFrom) {
        errs.fromDomain = "Enter the existing tracker domain to match.";
        firstBad ??= fromDomainRef.current;
      }
      if (!cleanTo) {
        errs.toDomain = "Enter the replacement tracker host (with optional :port).";
        firstBad ??= toDomainRef.current;
      }
      if (Object.keys(errs).length > 0) {
        setBatchFieldErrors(errs);
        firstBad?.focus();
        return null;
      }
      setBatchFieldErrors({});
      return {
        domainFilter: cleanFrom,
        op: { op: "swap_domain", from_domain: cleanFrom, to_domain: cleanTo },
      };
    }

    if (opKind === "rotate_passkey") {
      const cleanPasskey = newPasskey.trim();
      const cleanDomain = passkeyDomain.trim();
      if (!cleanPasskey) {
        errs.newPasskey = "Enter the replacement passkey value.";
        firstBad ??= newPasskeyRef.current;
      } else if (!cleanDomain && !unregisteredOnly) {
        errs.newPasskey =
          "Scope passkey rotation by entering a tracker domain or enabling Unregistered Only.";
        firstBad ??= newPasskeyRef.current;
      }
      if (Object.keys(errs).length > 0) {
        setBatchFieldErrors(errs);
        firstBad?.focus();
        return null;
      }
      setBatchFieldErrors({});
      return {
        domainFilter: cleanDomain || null,
        op: {
          op: "rotate_passkey",
          domain: cleanDomain || null,
          new_passkey: cleanPasskey,
        },
      };
    }

    const cleanRemove = removeDomain.trim();
    if (!cleanRemove) {
      errs.removeDomain = "Enter the tracker domain to remove.";
      firstBad ??= removeDomainRef.current;
    }
    if (Object.keys(errs).length > 0) {
      setBatchFieldErrors(errs);
      firstBad?.focus();
      return null;
    }
    setBatchFieldErrors({});
    return {
      domainFilter: cleanRemove,
      op: { op: "remove_domain", domain: cleanRemove },
    };
  };

  const runBatchEdit = async (dryRun: boolean) => {
    setBatchError(null);
    if (!capabilities.canManageTrackers) {
      setBatchError("Only Admin or Desktop UI scopes can edit torrent trackers.");
      return;
    }
    if (!transport.batchEditTrackers) {
      setBatchError("Batch tracker editing is unavailable on this transport.");
      return;
    }
    const built = validateAndBuildBatchOperation();
    if (!built) return;

    setBatchSubmitting(true);
    try {
      const report = await transport.batchEditTrackers({
        domain_filter: built.domainFilter,
        unregistered_only: unregisteredOnly,
        dry_run: dryRun,
        operation: built.op,
      });
      setPreviewReport(report);
      if (!dryRun) {
        setNewPasskey("");
        onNotify?.(
          `Updated trackers across ${report.updated_torrents} torrent${report.updated_torrents === 1 ? "" : "s"}`,
          "success",
        );
        onUpdated?.();
        void refreshData();
      }
    } catch (err: unknown) {
      setBatchError(err instanceof Error ? err.message : "Batch tracker operation failed");
    } finally {
      setBatchSubmitting(false);
    }
  };

  const handleSavePolicy = async (e: React.FormEvent) => {
    e.preventDefault();
    setPolicyError(null);
    setPolicyDomainError(null);
    if (!capabilities.canManageTrackers) {
      setPolicyError("Only Admin or Desktop UI scopes can change tracker policies.");
      return;
    }
    if (!transport.setTrackerPolicies) {
      setPolicyError("Tracker policy updates are unavailable on this transport.");
      return;
    }
    const cleanDom = policyDomain.trim().toLowerCase();
    if (!cleanDom) {
      setPolicyDomainError("Enter a domain or wildcard (for example *.example.org).");
      policyDomainRef.current?.focus();
      return;
    }

    const ratioNum = policyRatio.trim() ? Number(policyRatio.trim()) : null;
    if (ratioNum !== null && (!Number.isFinite(ratioNum) || ratioNum < 0)) {
      setPolicyError("Max ratio must be a non-negative finite number.");
      return;
    }
    const seedMinsNum = policySeedMins.trim() ? Number(policySeedMins.trim()) : null;
    if (seedMinsNum !== null && (!Number.isFinite(seedMinsNum) || seedMinsNum < 0)) {
      setPolicyError("Max seeding minutes must be a non-negative number.");
      return;
    }
    const dlKibNum = policyDlKib.trim() ? Number(policyDlKib.trim()) : null;
    if (dlKibNum !== null && (!Number.isFinite(dlKibNum) || dlKibNum < 0)) {
      setPolicyError("Download limit must be a non-negative number.");
      return;
    }
    const ulKibNum = policyUlKib.trim() ? Number(policyUlKib.trim()) : null;
    if (ulKibNum !== null && (!Number.isFinite(ulKibNum) || ulKibNum < 0)) {
      setPolicyError("Upload limit must be a non-negative number.");
      return;
    }

    const shareLimit =
      ratioNum !== null || seedMinsNum !== null
        ? {
            max_ratio: ratioNum,
            max_seeding_time_ms: seedMinsNum !== null ? Math.round(seedMinsNum * 60_000) : null,
            mode: policyMode,
            action: policyAction,
          }
        : null;

    const nextPolicy: TrackerDomainPolicy = {
      domain: cleanDom,
      share_limit: shareLimit,
      download_limit_bps: dlKibNum !== null ? Math.round(dlKibNum * 1024) : null,
      upload_limit_bps: ulKibNum !== null ? Math.round(ulKibNum * 1024) : null,
    };

    const merged = [...policies.filter((p) => p.domain !== cleanDom), nextPolicy];
    setPolicySaving(true);
    try {
      const resp = await transport.setTrackerPolicies({
        policies: merged,
        apply_existing: applyExisting,
      });
      setPolicies(resp.policies);
      onNotify?.(
        `Saved policy for ${cleanDom} (applied to ${resp.applied_torrents} existing)`,
        "success",
      );
      void refreshData();
    } catch (err: unknown) {
      setPolicyError(err instanceof Error ? err.message : "Failed to save domain policy");
    } finally {
      setPolicySaving(false);
    }
  };

  const handleRemovePolicy = async (domain: string) => {
    if (!capabilities.canManageTrackers || !transport.setTrackerPolicies) return;
    setPolicySaving(true);
    setPolicyError(null);
    try {
      const resp = await transport.setTrackerPolicies({
        policies: policies.filter((p) => p.domain !== domain),
        apply_existing: false,
      });
      setPolicies(resp.policies);
      onNotify?.(`Removed policy for ${domain}`, "info");
      void refreshData();
    } catch (err: unknown) {
      setPolicyError(err instanceof Error ? err.message : "Failed to remove domain policy");
    } finally {
      setPolicySaving(false);
    }
  };

  return (
    <ModalDialog
      open={open}
      labelledBy={titleId}
      onClose={onClose}
      cardClassName="modal-card create-torrent-modal"
      cardTestId="tracker-manager-modal"
    >
      <div className="modal-header">
        <div>
          <h2 id={titleId} className="modal-title">
            Tracker &amp; Passkey Manager
          </h2>
          <p className="muted-text" style={{ marginTop: "0.2rem" }}>
            Passkeys stay masked on reads. Preview edits before applying them across matching torrents.
          </p>
        </div>
        <button
          type="button"
          className="btn-xs btn-ghost"
          onClick={onClose}
          aria-label="Close Tracker Manager"
        >
          ✕
        </button>
      </div>

      <div className="inspector-tabs" role="tablist" aria-label="Tracker manager sections">
        {(
          [
            ["summary", `Domains (${domains.length})`],
            ["batch", "Batch Edit & Passkeys"],
            ["policies", `Domain Policies (${policies.length})`],
          ] as const
        ).map(([tabId, label]) => (
          <button
            key={tabId}
            type="button"
            role="tab"
            aria-selected={tab === tabId}
            className={`tab-btn ${tab === tabId ? "is-active" : ""}`}
            onClick={() => setTab(tabId)}
            data-testid={`tracker-tab-${tabId}`}
          >
            {label}
          </button>
        ))}
      </div>

      <div className="modal-body" style={{ display: "grid", gap: "0.9rem" }}>
        {tab === "summary" && (
          <div data-testid="tracker-summary-pane" style={{ display: "grid", gap: "0.65rem" }}>
            {summaryLoading && <p className="muted-text">Loading tracker summary...</p>}
            {summaryError && (
              <p role="alert" className="field-error">
                {summaryError}
              </p>
            )}
            {!summaryLoading && domains.length === 0 && (
              <p className="muted-text">No active torrents with trackers found.</p>
            )}
            {domains.map((entry) => (
              <div
                key={entry.domain}
                className="kv-row"
                style={{
                  display: "flex",
                  justifyContent: "space-between",
                  alignItems: "center",
                  gap: "0.75rem",
                  padding: "0.55rem 0.7rem",
                }}
                data-testid={`tracker-domain-row-${entry.domain}`}
              >
                <div>
                  <strong>{entry.domain}</strong>
                  <div className="muted-text" style={{ fontSize: "0.82rem" }}>
                    {entry.torrent_count} torrent{entry.torrent_count === 1 ? "" : "s"} ·{" "}
                    {entry.working_count} working · {entry.unregistered_count} unregistered ·{" "}
                    {entry.error_count} errors
                    {entry.policy ? " · policy active" : ""}
                  </div>
                </div>
                {capabilities.canManageTrackers && (
                  <div style={{ display: "flex", gap: "0.4rem" }}>
                    <button
                      type="button"
                      className="btn-xs"
                      onClick={() => {
                        setFromDomain(entry.domain);
                        setPasskeyDomain(entry.domain);
                        setRemoveDomain(entry.domain);
                        setTab("batch");
                      }}
                    >
                      Edit
                    </button>
                    <button
                      type="button"
                      className="btn-xs"
                      onClick={() => {
                        setPolicyDomain(entry.domain);
                        setTab("policies");
                      }}
                    >
                      Policy
                    </button>
                  </div>
                )}
              </div>
            ))}
          </div>
        )}

        {tab === "batch" && (
          <form
            noValidate
            onSubmit={(e) => {
              e.preventDefault();
              void runBatchEdit(true);
            }}
            style={{ display: "grid", gap: "0.85rem" }}
            data-testid="tracker-batch-form"
          >
            {!capabilities.canManageTrackers && (
              <p role="alert" className="field-error" data-testid="tracker-rbac-readonly-note">
                Read-only for your current RBAC scope. Sign in with Desktop UI or Admin to modify trackers.
              </p>
            )}

            <div style={{ display: "flex", gap: "0.5rem", flexWrap: "wrap" }}>
              {(
                [
                  ["swap_domain", "Swap Domain"],
                  ["rotate_passkey", "Rotate Passkey"],
                  ["remove_domain", "Remove Domain"],
                ] as const
              ).map(([kind, label]) => (
                <button
                  key={kind}
                  type="button"
                  className={`btn-compact ${opKind === kind ? "btn-primary" : ""}`}
                  aria-pressed={opKind === kind}
                  onClick={() => {
                    setOpKind(kind);
                    setBatchFieldErrors({});
                    setBatchError(null);
                  }}
                  data-testid={`batch-op-${kind}`}
                >
                  {label}
                </button>
              ))}
            </div>

            {opKind === "swap_domain" && (
              <div className="create-grid-two">
                <div className="field-label">
                  <label htmlFor={fromDomainId}>Existing Domain</label>
                  <input
                    ref={fromDomainRef}
                    id={fromDomainId}
                    name="from_domain"
                    type="text"
                    value={fromDomain}
                    onChange={(e) => setFromDomain(e.target.value)}
                    placeholder="old.tracker.example"
                    aria-invalid={Boolean(batchFieldErrors.fromDomain)}
                    aria-describedby={batchFieldErrors.fromDomain ? fromDomainErrId : undefined}
                    data-testid="batch-from-domain-input"
                  />
                  {batchFieldErrors.fromDomain && (
                    <span id={fromDomainErrId} className="field-error">
                      {batchFieldErrors.fromDomain}
                    </span>
                  )}
                </div>
                <div className="field-label">
                  <label htmlFor={toDomainId}>New Host (optional :port)</label>
                  <input
                    ref={toDomainRef}
                    id={toDomainId}
                    name="to_domain"
                    type="text"
                    value={toDomain}
                    onChange={(e) => setToDomain(e.target.value)}
                    placeholder="new.tracker.example"
                    aria-invalid={Boolean(batchFieldErrors.toDomain)}
                    aria-describedby={batchFieldErrors.toDomain ? toDomainErrId : undefined}
                    data-testid="batch-to-domain-input"
                  />
                  {batchFieldErrors.toDomain && (
                    <span id={toDomainErrId} className="field-error">
                      {batchFieldErrors.toDomain}
                    </span>
                  )}
                </div>
              </div>
            )}

            {opKind === "rotate_passkey" && (
              <div className="create-grid-two">
                <div className="field-label">
                  <label htmlFor={passkeyDomainId}>Tracker Domain Filter</label>
                  <input
                    id={passkeyDomainId}
                    name="domain"
                    type="text"
                    value={passkeyDomain}
                    onChange={(e) => setPasskeyDomain(e.target.value)}
                    placeholder="tracker.example"
                    data-testid="batch-passkey-domain-input"
                  />
                </div>
                <div className="field-label">
                  <label htmlFor={newPasskeyId}>New Passkey</label>
                  <div style={{ display: "flex", gap: "0.4rem" }}>
                    <input
                      ref={newPasskeyRef}
                      id={newPasskeyId}
                      name="new_passkey"
                      type={showPasskey ? "text" : "password"}
                      value={newPasskey}
                      onChange={(e) => setNewPasskey(e.target.value)}
                      autoComplete="off"
                      spellCheck={false}
                      aria-invalid={Boolean(batchFieldErrors.newPasskey)}
                      aria-describedby={batchFieldErrors.newPasskey ? newPasskeyErrId : undefined}
                      data-testid="batch-new-passkey-input"
                      style={{ flex: 1 }}
                    />
                    <button
                      type="button"
                      className="btn-xs"
                      aria-pressed={showPasskey}
                      onClick={() => setShowPasskey((v) => !v)}
                      data-testid="batch-toggle-passkey-btn"
                    >
                      {showPasskey ? "Hide" : "Show"}
                    </button>
                  </div>
                  {batchFieldErrors.newPasskey && (
                    <span id={newPasskeyErrId} className="field-error">
                      {batchFieldErrors.newPasskey}
                    </span>
                  )}
                </div>
              </div>
            )}

            {opKind === "remove_domain" && (
              <div className="field-label">
                <label htmlFor={removeDomainId}>Tracker Domain to Remove</label>
                <input
                  ref={removeDomainRef}
                  id={removeDomainId}
                  name="remove_domain"
                  type="text"
                  value={removeDomain}
                  onChange={(e) => setRemoveDomain(e.target.value)}
                  placeholder="dead.tracker.example"
                  aria-invalid={Boolean(batchFieldErrors.removeDomain)}
                  aria-describedby={batchFieldErrors.removeDomain ? removeDomainErrId : undefined}
                  data-testid="batch-remove-domain-input"
                />
                {batchFieldErrors.removeDomain && (
                  <span id={removeDomainErrId} className="field-error">
                    {batchFieldErrors.removeDomain}
                  </span>
                )}
              </div>
            )}

            <label className="inline-check">
              <input
                type="checkbox"
                checked={unregisteredOnly}
                onChange={(e) => setUnregisteredOnly(e.target.checked)}
                data-testid="batch-unregistered-only-checkbox"
              />
              <span>Only affect torrents currently flagged Unregistered</span>
            </label>

            {batchError && (
              <p role="alert" className="field-error" data-testid="batch-error-alert">
                {batchError}
              </p>
            )}

            <div style={{ display: "flex", gap: "0.5rem" }}>
              <button
                type="submit"
                className="btn-compact"
                disabled={batchSubmitting || !capabilities.canManageTrackers}
                data-testid="batch-preview-btn"
              >
                {batchSubmitting ? "Working..." : "Dry-Run Preview"}
              </button>
              <button
                type="button"
                className="btn-primary"
                disabled={batchSubmitting || !capabilities.canManageTrackers}
                onClick={() => void runBatchEdit(false)}
                data-testid="batch-apply-btn"
              >
                Apply Batch Edit
              </button>
            </div>

            {previewReport && (
              <div
                className="kv-row"
                style={{ display: "grid", gap: "0.45rem", padding: "0.65rem" }}
                data-testid="batch-preview-report"
              >
                <strong>
                  {previewReport.dry_run ? "Dry-Run Preview" : "Applied Summary"}:{" "}
                  {previewReport.updated_torrents} updated / {previewReport.matched_torrents} matched
                </strong>
                {previewReport.changes.map((c) => (
                  <div
                    key={c.torrent_id}
                    style={{ fontSize: "0.82rem", borderTop: "1px solid var(--border-subtle)", paddingTop: "0.35rem" }}
                    data-testid={`batch-change-row-${c.torrent_id}`}
                  >
                    <div>
                      <strong>#{c.torrent_id}</strong> {c.name} ({c.changed ? "will change" : "unchanged"})
                    </div>
                    <div className="muted-text" dir="ltr">
                      Before: {c.masked_before.flat().join(", ") || "none"}
                    </div>
                    <div className="muted-text" dir="ltr">
                      After: {c.masked_after.flat().join(", ") || "none"}
                    </div>
                  </div>
                ))}
              </div>
            )}
          </form>
        )}

        {tab === "policies" && (
          <div style={{ display: "grid", gap: "0.85rem" }} data-testid="tracker-policies-pane">
            {policies.length > 0 && (
              <div style={{ display: "grid", gap: "0.4rem" }}>
                {policies.map((p) => (
                  <div
                    key={p.domain}
                    className="kv-row"
                    style={{
                      display: "flex",
                      justifyContent: "space-between",
                      alignItems: "center",
                      gap: "0.5rem",
                      padding: "0.45rem 0.65rem",
                    }}
                    data-testid={`tracker-policy-row-${p.domain}`}
                  >
                    <div style={{ fontSize: "0.85rem" }}>
                      <strong>{p.domain}</strong>
                      <div className="muted-text">
                        {p.share_limit?.max_ratio !== undefined && p.share_limit?.max_ratio !== null
                          ? `Ratio ${p.share_limit.max_ratio}`
                          : "No ratio cap"}
                        {p.download_limit_bps !== undefined && p.download_limit_bps !== null
                          ? ` · DL ${Math.round(p.download_limit_bps / 1024)} KiB/s`
                          : ""}
                        {p.upload_limit_bps !== undefined && p.upload_limit_bps !== null
                          ? ` · UL ${Math.round(p.upload_limit_bps / 1024)} KiB/s`
                          : ""}
                      </div>
                    </div>
                    {capabilities.canManageTrackers && (
                      <button
                        type="button"
                        className="btn-xs"
                        onClick={() => void handleRemovePolicy(p.domain)}
                        disabled={policySaving}
                      >
                        Remove
                      </button>
                    )}
                  </div>
                ))}
              </div>
            )}

            <form
              noValidate
              onSubmit={(e) => void handleSavePolicy(e)}
              style={{ display: "grid", gap: "0.75rem" }}
              data-testid="tracker-policy-form"
            >
              <div className="field-label">
                <label htmlFor={policyDomainId}>Tracker Domain or Wildcard</label>
                <input
                  ref={policyDomainRef}
                  id={policyDomainId}
                  name="policy_domain"
                  type="text"
                  value={policyDomain}
                  onChange={(e) => setPolicyDomain(e.target.value)}
                  placeholder="*.tracker.example"
                  aria-invalid={Boolean(policyDomainError)}
                  aria-describedby={policyDomainError ? policyDomainErrId : undefined}
                  data-testid="policy-domain-input"
                />
                {policyDomainError && (
                  <span id={policyDomainErrId} className="field-error">
                    {policyDomainError}
                  </span>
                )}
              </div>

              <div className="create-grid-two">
                <div className="field-label">
                  <label htmlFor={policyRatioId}>Max Share Ratio (optional)</label>
                  <input
                    id={policyRatioId}
                    name="max_ratio"
                    type="number"
                    step="0.1"
                    min="0"
                    value={policyRatio}
                    onChange={(e) => setPolicyRatio(e.target.value)}
                    placeholder="2.0"
                    data-testid="policy-ratio-input"
                  />
                </div>
                <div className="field-label">
                  <label htmlFor={policySeedMinsId}>Max Seeding Minutes (optional)</label>
                  <input
                    id={policySeedMinsId}
                    name="max_seeding_mins"
                    type="number"
                    min="0"
                    value={policySeedMins}
                    onChange={(e) => setPolicySeedMins(e.target.value)}
                    placeholder="1440"
                  />
                </div>
              </div>

              <div className="create-grid-two">
                <div className="field-label">
                  <label htmlFor={policyDlKibId}>Download Cap KiB/s (0 = unlimited)</label>
                  <input
                    id={policyDlKibId}
                    name="dl_kib"
                    type="number"
                    min="0"
                    value={policyDlKib}
                    onChange={(e) => setPolicyDlKib(e.target.value)}
                    placeholder="0"
                  />
                </div>
                <div className="field-label">
                  <label htmlFor={policyUlKibId}>Upload Cap KiB/s (0 = unlimited)</label>
                  <input
                    id={policyUlKibId}
                    name="ul_kib"
                    type="number"
                    min="0"
                    value={policyUlKib}
                    onChange={(e) => setPolicyUlKib(e.target.value)}
                    placeholder="512"
                    data-testid="policy-ul-kib-input"
                  />
                </div>
              </div>

              <div className="create-grid-two">
                <div className="field-label">
                  <label htmlFor={`${policyRatioId}-mode`}>Limit Match Mode</label>
                  <select
                    id={`${policyRatioId}-mode`}
                    value={policyMode}
                    onChange={(e) => setPolicyMode(e.target.value as ShareLimitMode)}
                  >
                    <option value="match_any">Match Any Limit</option>
                    <option value="match_all">Match All Limits</option>
                  </select>
                </div>
                <div className="field-label">
                  <label htmlFor={`${policyRatioId}-action`}>Limit Reached Action</label>
                  <select
                    id={`${policyRatioId}-action`}
                    value={policyAction}
                    onChange={(e) => setPolicyAction(e.target.value as ShareLimitAction)}
                  >
                    <option value="pause">Pause Torrent</option>
                    <option value="remove">Remove Torrent</option>
                  </select>
                </div>
              </div>

              <label className="inline-check">
                <input
                  type="checkbox"
                  checked={applyExisting}
                  onChange={(e) => setApplyExisting(e.target.checked)}
                />
                <span>Apply immediately to existing matching torrents</span>
              </label>

              {policyError && (
                <p role="alert" className="field-error">
                  {policyError}
                </p>
              )}

              <div>
                <button
                  type="submit"
                  className="btn-primary"
                  disabled={policySaving || !capabilities.canManageTrackers}
                  data-testid="policy-save-btn"
                >
                  {policySaving ? "Saving..." : "Save Domain Policy"}
                </button>
              </div>
            </form>
          </div>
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
