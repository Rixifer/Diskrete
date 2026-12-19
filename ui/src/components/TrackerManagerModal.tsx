import React, { useEffect, useId, useMemo, useRef, useState } from "react";
import { revealAndEscapeBidi } from "../security/filenameSafety";
import type { RbacCapabilities } from "../security/rbac";
import "../styles/tracker-manager.css";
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
type DomainHealthFilter = "all" | "unregistered" | "errors" | "policy";

const TAB_ORDER: readonly TrackerModalTab[] = ["summary", "batch", "policies"];

function safeDisplay(raw: string): string {
  return revealAndEscapeBidi(raw).safeDisplayName;
}

function renderSafeTrackerUrls(urlLists: string[][]): React.ReactNode {
  const flat = urlLists.flat();
  if (flat.length === 0) {
    return "none";
  }
  return flat.map((raw, idx) => {
    const safe = safeDisplay(raw);
    const parts = safe.split(/(<redacted>)/g);
    return (
      <React.Fragment key={`${idx}-${safe}`}>
        {idx > 0 && ", "}
        {parts.map((part, pIdx) =>
          part === "<redacted>" ? (
            <span key={pIdx} className="tm-redacted-token">
              {part}
            </span>
          ) : (
            <React.Fragment key={pIdx}>{part}</React.Fragment>
          ),
        )}
      </React.Fragment>
    );
  });
}

function formatPolicySummary(policy: TrackerDomainPolicy): string {
  const parts: string[] = [];
  if (policy.share_limit?.max_ratio !== undefined && policy.share_limit?.max_ratio !== null) {
    parts.push(`Ratio ${policy.share_limit.max_ratio}`);
  } else {
    parts.push("No ratio cap");
  }
  if (
    policy.share_limit?.max_seeding_time_ms !== undefined &&
    policy.share_limit?.max_seeding_time_ms !== null
  ) {
    parts.push(`${Math.round(policy.share_limit.max_seeding_time_ms / 60_000)}m seed`);
  }
  if (policy.download_limit_bps !== undefined && policy.download_limit_bps !== null) {
    parts.push(`DL ${Math.round(policy.download_limit_bps / 1024)} KiB/s`);
  }
  if (policy.upload_limit_bps !== undefined && policy.upload_limit_bps !== null) {
    parts.push(`UL ${Math.round(policy.upload_limit_bps / 1024)} KiB/s`);
  }
  return parts.join(" · ");
}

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
  const tabBaseId = useId();
  const domainListId = useId();
  const domainSearchId = useId();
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

  const tabRefs = useRef<Record<TrackerModalTab, HTMLButtonElement | null>>({
    summary: null,
    batch: null,
    policies: null,
  });
  const fromDomainRef = useRef<HTMLInputElement | null>(null);
  const toDomainRef = useRef<HTMLInputElement | null>(null);
  const newPasskeyRef = useRef<HTMLInputElement | null>(null);
  const removeDomainRef = useRef<HTMLInputElement | null>(null);
  const policyDomainRef = useRef<HTMLInputElement | null>(null);
  const modalSessionRef = useRef(0);
  const mountedRef = useRef(true);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      modalSessionRef.current += 1;
    };
  }, []);

  const [tab, setTab] = useState<TrackerModalTab>("summary");
  const [summaryLoading, setSummaryLoading] = useState(false);
  const [summaryError, setSummaryError] = useState<string | null>(null);
  const [domains, setDomains] = useState<TrackerDomainSummaryEntry[]>([]);
  const [policies, setPolicies] = useState<TrackerDomainPolicy[]>([]);
  const [domainQuery, setDomainQuery] = useState("");
  const [healthFilter, setHealthFilter] = useState<DomainHealthFilter>("all");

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

  const refreshData = async (syncInitialPolicy = false) => {
    if (!transport.getTrackerSummary && !transport.getTrackerPolicies) return;
    const sessionId = modalSessionRef.current;
    setSummaryLoading(true);
    setSummaryError(null);
    try {
      const [sumResp, polResp] = await Promise.all([
        transport.getTrackerSummary ? transport.getTrackerSummary() : Promise.resolve({ domains: [] }),
        transport.getTrackerPolicies
          ? transport.getTrackerPolicies()
          : Promise.resolve({ policies: [], applied_torrents: 0 }),
      ]);
      if (!mountedRef.current || modalSessionRef.current !== sessionId) return;
      setDomains(sumResp.domains);
      setPolicies(polResp.policies);
      if (syncInitialPolicy) {
        const cleanInitial = initialDomainFilter.trim().toLowerCase();
        const matchingPolicy = cleanInitial
          ? polResp.policies.find((p) => p.domain.toLowerCase() === cleanInitial) ?? null
          : null;
        populatePolicyEditor(initialDomainFilter, matchingPolicy);
      }
    } catch (err: unknown) {
      if (!mountedRef.current || modalSessionRef.current !== sessionId) return;
      setSummaryError(err instanceof Error ? err.message : "Failed to load tracker summary");
    } finally {
      if (mountedRef.current && modalSessionRef.current === sessionId) {
        setSummaryLoading(false);
      }
    }
  };

  useEffect(() => {
    modalSessionRef.current += 1;
    if (!open) {
      // Clear any typed tracker passkey and reset view state as soon as the modal closes.
      setNewPasskey("");
      setShowPasskey(false);
      setTab("summary");
      setOpKind("swap_domain");
      return;
    }
    setFromDomain(initialDomainFilter);
    setToDomain("");
    setPasskeyDomain(initialDomainFilter);
    setRemoveDomain(initialDomainFilter);
    setBatchSubmitting(false);
    setPolicySaving(false);
    setPreviewReport(null);
    setBatchError(null);
    setBatchFieldErrors({});
    setNewPasskey("");
    setShowPasskey(false);
    setDomainQuery("");
    setHealthFilter("all");
    const cleanInitial = initialDomainFilter.trim().toLowerCase();
    const existingPolicy = cleanInitial
      ? policies.find((p) => p.domain.toLowerCase() === cleanInitial) ?? null
      : null;
    populatePolicyEditor(initialDomainFilter, existingPolicy);
    void refreshData(true);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open, initialDomainFilter]);

  const filterCounts = useMemo(() => {
    let unregistered = 0;
    let errors = 0;
    let policy = 0;
    for (const entry of domains) {
      if (entry.unregistered_count > 0) unregistered += 1;
      if (entry.error_count > 0) errors += 1;
      if (entry.policy) policy += 1;
    }
    return {
      all: domains.length,
      unregistered,
      errors,
      policy,
    };
  }, [domains]);

  const filteredDomains = useMemo(() => {
    const q = domainQuery.trim().toLowerCase();
    return domains.filter((entry) => {
      if (healthFilter === "unregistered" && entry.unregistered_count === 0) return false;
      if (healthFilter === "errors" && entry.error_count === 0) return false;
      if (healthFilter === "policy" && !entry.policy) return false;
      if (q && !entry.domain.toLowerCase().includes(q)) return false;
      return true;
    });
  }, [domains, domainQuery, healthFilter]);

  const populatePolicyEditor = (domain: string, existing?: TrackerDomainPolicy | null) => {
    setPolicyDomain(domain);
    setPolicyDomainError(null);
    setPolicyError(null);
    if (existing) {
      setPolicyRatio(
        existing.share_limit?.max_ratio !== undefined && existing.share_limit?.max_ratio !== null
          ? String(existing.share_limit.max_ratio)
          : "",
      );
      setPolicySeedMins(
        existing.share_limit?.max_seeding_time_ms !== undefined &&
          existing.share_limit?.max_seeding_time_ms !== null
          ? String(Math.round(existing.share_limit.max_seeding_time_ms / 60_000))
          : "",
      );
      setPolicyDlKib(
        existing.download_limit_bps !== undefined && existing.download_limit_bps !== null
          ? String(Math.round(existing.download_limit_bps / 1024))
          : "",
      );
      setPolicyUlKib(
        existing.upload_limit_bps !== undefined && existing.upload_limit_bps !== null
          ? String(Math.round(existing.upload_limit_bps / 1024))
          : "",
      );
      setPolicyMode(existing.share_limit?.mode ?? "match_any");
      setPolicyAction(existing.share_limit?.action ?? "pause");
    } else {
      setPolicyRatio("");
      setPolicySeedMins("");
      setPolicyDlKib("");
      setPolicyUlKib("");
      setPolicyMode("match_any");
      setPolicyAction("pause");
    }
  };

  const handleTabKeyDown = (e: React.KeyboardEvent<HTMLButtonElement>, current: TrackerModalTab) => {
    const idx = TAB_ORDER.indexOf(current);
    if (idx === -1) return;
    let nextIdx: number | null = null;
    if (e.key === "ArrowRight") {
      nextIdx = (idx + 1) % TAB_ORDER.length;
    } else if (e.key === "ArrowLeft") {
      nextIdx = (idx - 1 + TAB_ORDER.length) % TAB_ORDER.length;
    } else if (e.key === "Home") {
      nextIdx = 0;
    } else if (e.key === "End") {
      nextIdx = TAB_ORDER.length - 1;
    }
    if (nextIdx !== null) {
      e.preventDefault();
      const nextTab = TAB_ORDER[nextIdx]!;
      setTab(nextTab);
      tabRefs.current[nextTab]?.focus();
    }
  };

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

    const session = modalSessionRef.current;
    setBatchSubmitting(true);
    try {
      const report = await transport.batchEditTrackers({
        domain_filter: built.domainFilter,
        unregistered_only: unregisteredOnly,
        dry_run: dryRun,
        operation: built.op,
      });
      if (!mountedRef.current || modalSessionRef.current !== session) return;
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
      if (!mountedRef.current || modalSessionRef.current !== session) return;
      setBatchError(err instanceof Error ? err.message : "Batch tracker operation failed");
    } finally {
      if (mountedRef.current && modalSessionRef.current === session) {
        setBatchSubmitting(false);
      }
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

    const session = modalSessionRef.current;
    const merged = [...policies.filter((p) => p.domain !== cleanDom), nextPolicy];
    setPolicySaving(true);
    try {
      const resp = await transport.setTrackerPolicies({
        policies: merged,
        apply_existing: applyExisting,
      });
      if (!mountedRef.current || modalSessionRef.current !== session) return;
      setPolicies(resp.policies);
      onNotify?.(
        `Saved policy for ${cleanDom} (applied to ${resp.applied_torrents} existing)`,
        "success",
      );
      void refreshData();
    } catch (err: unknown) {
      if (!mountedRef.current || modalSessionRef.current !== session) return;
      setPolicyError(err instanceof Error ? err.message : "Failed to save domain policy");
    } finally {
      if (mountedRef.current && modalSessionRef.current === session) {
        setPolicySaving(false);
      }
    }
  };

  const handleRemovePolicy = async (domain: string) => {
    if (!capabilities.canManageTrackers || !transport.setTrackerPolicies) return;
    const session = modalSessionRef.current;
    setPolicySaving(true);
    setPolicyError(null);
    try {
      const resp = await transport.setTrackerPolicies({
        policies: policies.filter((p) => p.domain !== domain),
        apply_existing: false,
      });
      if (!mountedRef.current || modalSessionRef.current !== session) return;
      setPolicies(resp.policies);
      onNotify?.(`Removed policy for ${domain}`, "info");
      void refreshData();
    } catch (err: unknown) {
      if (!mountedRef.current || modalSessionRef.current !== session) return;
      setPolicyError(err instanceof Error ? err.message : "Failed to remove domain policy");
    } finally {
      if (mountedRef.current && modalSessionRef.current === session) {
        setPolicySaving(false);
      }
    }
  };

  const totalTorrentsTagged = useMemo(
    () => domains.reduce((acc, entry) => acc + entry.torrent_count, 0),
    [domains],
  );

  return (
    <ModalDialog
      open={open}
      labelledBy={titleId}
      onClose={onClose}
      cardClassName="modal-card tracker-manager-modal"
      cardTestId="tracker-manager-modal"
    >
      <div className="modal-header tm-header">
        <div>
          <div className="tm-title-row">
            <h2 id={titleId} className="modal-title">
              Tracker &amp; Passkey Manager
            </h2>
            <span className="tm-eyebrow">Masked Reads</span>
          </div>
          <p className="tm-subtitle">
            Passkeys stay masked on reads. Preview edits before applying them across matching torrents.
          </p>
        </div>
        <button
          type="button"
          className="modal-close-btn"
          onClick={onClose}
          aria-label="Close Tracker Manager"
        >
          ✕
        </button>
      </div>

      <div className="tm-tabs-bar">
        <div className="tm-tabs" role="tablist" aria-label="Tracker manager sections">
          {(
            [
              ["summary", "Domains", domains.length],
              ["batch", "Batch Edit & Passkeys", null],
              ["policies", "Domain Policies", policies.length],
            ] as const
          ).map(([tabId, label, count]) => (
            <button
              key={tabId}
              id={`${tabBaseId}-${tabId}`}
              ref={(el) => {
                tabRefs.current[tabId] = el;
              }}
              type="button"
              role="tab"
              aria-selected={tab === tabId}
              className={`tm-tab-btn ${tab === tabId ? "is-active" : ""}`}
              onClick={() => setTab(tabId)}
              onKeyDown={(e) => handleTabKeyDown(e, tabId)}
              data-testid={`tracker-tab-${tabId}`}
            >
              <span>{label}</span>
              {count !== null && <span className="tm-tab-count tabular-nums">({count})</span>}
            </button>
          ))}
        </div>
      </div>

      <datalist id={domainListId}>
        {domains.map((entry) => (
          <option key={entry.domain} value={entry.domain} />
        ))}
      </datalist>

      {tab === "summary" && (
        <div
          className="tm-panel"
          role="tabpanel"
          aria-labelledby={`${tabBaseId}-summary`}
          data-testid="tracker-summary-pane"
        >
          <div className="tm-scroll">
            <div className="tm-toolbar">
              <div className="tm-search-wrap" role="search">
                <span className="tm-search-icon" aria-hidden="true">
                  <svg width="13" height="13" viewBox="0 0 16 16" fill="none">
                    <circle cx="7" cy="7" r="5" stroke="currentColor" strokeWidth="1.5" />
                    <path d="M11 11L14.5 14.5" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" />
                  </svg>
                </span>
                <input
                  id={domainSearchId}
                  type="search"
                  className="tm-search-input"
                  value={domainQuery}
                  onChange={(e) => setDomainQuery(e.target.value)}
                  placeholder="Filter domains..."
                  aria-label="Filter tracker domains"
                  autoComplete="off"
                  spellCheck={false}
                  data-testid="tracker-domain-search-input"
                />
                {domainQuery && (
                  <button
                    type="button"
                    className="tm-search-clear"
                    onClick={() => setDomainQuery("")}
                    aria-label="Clear domain filter"
                  >
                    ✕
                  </button>
                )}
              </div>

              <div className="tm-filter-strip" role="group" aria-label="Tracker health filter">
                {(
                  [
                    ["all", "All", filterCounts.all],
                    ["unregistered", "Unregistered", filterCounts.unregistered],
                    ["errors", "Errors", filterCounts.errors],
                    ["policy", "Policy", filterCounts.policy],
                  ] as const
                ).map(([filterId, label, count]) => (
                  <button
                    key={filterId}
                    type="button"
                    className="tm-filter-chip"
                    aria-pressed={healthFilter === filterId}
                    onClick={() => setHealthFilter(filterId)}
                    data-testid={`tracker-domain-filter-${filterId}`}
                  >
                    <span>{label}</span>
                    <span className="tabular-nums">{count}</span>
                  </button>
                ))}
              </div>

              <div className="tm-toolbar-meta">
                <span className="tabular-nums">
                  {filteredDomains.length} of {domains.length}
                </span>
                <button
                  type="button"
                  className="btn-xs"
                  onClick={() => void refreshData()}
                  disabled={summaryLoading}
                >
                  {summaryLoading ? "Refreshing..." : "Refresh"}
                </button>
              </div>
            </div>

            {summaryError && (
              <p role="alert" className="tm-alert-banner">
                {summaryError}
              </p>
            )}

            {summaryLoading && domains.length === 0 && (
              <div className="tm-empty-box">
                <p className="tm-empty-copy">Loading tracker summary...</p>
              </div>
            )}

            {!summaryLoading && domains.length === 0 && !summaryError && (
              <div className="tm-empty-box">
                <p className="tm-empty-copy">No active torrents with trackers found.</p>
              </div>
            )}

            {domains.length > 0 && filteredDomains.length === 0 && (
              <div className="tm-empty-box">
                <p className="tm-empty-copy">No tracker domains match the current filter.</p>
                <button
                  type="button"
                  className="btn-xs"
                  onClick={() => {
                    setDomainQuery("");
                    setHealthFilter("all");
                  }}
                >
                  Reset Filters
                </button>
              </div>
            )}

            {filteredDomains.length > 0 && (
              <div className="tm-table-shell">
                <table className="tm-domain-table">
                  <thead>
                    <tr>
                      <th scope="col">Domain</th>
                      <th scope="col" className="is-num">
                        Torrents
                      </th>
                      <th scope="col" className="is-num">
                        Working
                      </th>
                      <th scope="col" className="is-num">
                        Unreg
                      </th>
                      <th scope="col" className="is-num">
                        Errors
                      </th>
                      <th scope="col" className="is-policy">
                        Policy
                      </th>
                      {capabilities.canManageTrackers && (
                        <th scope="col" className="is-actions">
                          Actions
                        </th>
                      )}
                    </tr>
                  </thead>
                  <tbody>
                    {filteredDomains.map((entry) => {
                      const displayDomain = safeDisplay(entry.domain);
                      return (
                        <tr
                          key={entry.domain}
                          className="tm-domain-row"
                          data-testid={`tracker-domain-row-${entry.domain}`}
                        >
                          <td data-label="Domain">
                            <span className="tm-domain-name" dir="ltr" title={displayDomain}>
                              {displayDomain}
                            </span>
                          </td>
                          <td data-label="Torrents" className="is-num tabular-nums">
                            {entry.torrent_count}
                          </td>
                          <td
                            data-label="Working"
                            className={`is-num tabular-nums ${
                              entry.working_count > 0 ? "tm-metric-ok" : "tm-metric-zero"
                            }`}
                          >
                            {entry.working_count}
                          </td>
                          <td
                            data-label="Unregistered"
                            className={`is-num tabular-nums ${
                              entry.unregistered_count > 0 ? "tm-metric-warn" : "tm-metric-zero"
                            }`}
                          >
                            {entry.unregistered_count}
                          </td>
                          <td
                            data-label="Errors"
                            className={`is-num tabular-nums ${
                              entry.error_count > 0 ? "tm-metric-danger" : "tm-metric-zero"
                            }`}
                          >
                            {entry.error_count}
                          </td>
                          <td data-label="Policy" className="is-policy">
                            <span
                              className={`tm-policy-state ${entry.policy ? "is-active" : "is-none"}`}
                            >
                              <span className="tm-dot" aria-hidden="true" />
                              {entry.policy ? "Active" : "None"}
                            </span>
                          </td>
                          {capabilities.canManageTrackers && (
                            <td className="is-actions">
                              <div className="tm-row-actions">
                                <button
                                  type="button"
                                  className="btn-xs"
                                  onClick={() => {
                                    setFromDomain(entry.domain);
                                    setToDomain("");
                                    setPasskeyDomain(entry.domain);
                                    setRemoveDomain(entry.domain);
                                    setBatchFieldErrors({});
                                    setBatchError(null);
                                    setPreviewReport(null);
                                    setTab("batch");
                                  }}
                                >
                                  Edit
                                </button>
                                <button
                                  type="button"
                                  className="btn-xs"
                                  onClick={() => {
                                    populatePolicyEditor(entry.domain, entry.policy);
                                    setTab("policies");
                                  }}
                                >
                                  Policy
                                </button>
                              </div>
                            </td>
                          )}
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}
          </div>

          <div className="modal-footer tm-footer">
            <span className="tm-footer-note tabular-nums">
              {domains.length} domain{domains.length === 1 ? "" : "s"} · {totalTorrentsTagged} torrent
              {totalTorrentsTagged === 1 ? "" : "s"} indexed
            </span>
            <div className="tm-footer-actions">
              {capabilities.canManageTrackers && (
                <button
                  type="button"
                  className="btn-compact"
                  onClick={() => setTab("batch")}
                >
                  Batch Edit
                </button>
              )}
              <button type="button" className="btn-compact" onClick={onClose}>
                Close
              </button>
            </div>
          </div>
        </div>
      )}

      {tab === "batch" && (
        <form
          noValidate
          className="tm-panel"
          role="tabpanel"
          aria-labelledby={`${tabBaseId}-batch`}
          onSubmit={(e) => {
            e.preventDefault();
            void runBatchEdit(true);
          }}
          data-testid="tracker-batch-form"
        >
          <div className="tm-scroll">
            {!capabilities.canManageTrackers && (
              <p role="alert" className="tm-alert-banner" data-testid="tracker-rbac-readonly-note">
                Read-only for your current RBAC scope. Sign in with Desktop UI or Admin to modify trackers.
              </p>
            )}

            <div className="tm-op-rail" role="group" aria-label="Batch tracker operation">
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
                  className="tm-op-btn"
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

            <div className="tm-card-section">
              {opKind === "swap_domain" && (
                <div className="create-grid-two">
                  <div className="field-label">
                    <label htmlFor={fromDomainId}>Existing Domain</label>
                    <input
                      ref={fromDomainRef}
                      id={fromDomainId}
                      name="from_domain"
                      type="text"
                      list={domains.length > 0 ? domainListId : undefined}
                      className="tm-mono-input"
                      value={fromDomain}
                      onChange={(e) => {
                        setFromDomain(e.target.value);
                        if (batchFieldErrors.fromDomain) {
                          setBatchFieldErrors((prev) => ({ ...prev, fromDomain: "" }));
                        }
                      }}
                      placeholder="old.tracker.example"
                      autoComplete="off"
                      spellCheck={false}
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
                      className="tm-mono-input"
                      value={toDomain}
                      onChange={(e) => {
                        setToDomain(e.target.value);
                        if (batchFieldErrors.toDomain) {
                          setBatchFieldErrors((prev) => ({ ...prev, toDomain: "" }));
                        }
                      }}
                      placeholder="new.tracker.example"
                      autoComplete="off"
                      spellCheck={false}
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
                      list={domains.length > 0 ? domainListId : undefined}
                      className="tm-mono-input"
                      value={passkeyDomain}
                      onChange={(e) => setPasskeyDomain(e.target.value)}
                      placeholder="tracker.example"
                      autoComplete="off"
                      spellCheck={false}
                      data-testid="batch-passkey-domain-input"
                    />
                  </div>
                  <div className="field-label">
                    <div className="tm-field-head">
                      <label htmlFor={newPasskeyId}>New Passkey</label>
                      <span className="tm-field-hint">
                        {showPasskey ? "Visible in field" : "Masked"}
                      </span>
                    </div>
                    <div className="tm-passkey-row">
                      <input
                        ref={newPasskeyRef}
                        id={newPasskeyId}
                        name="new_passkey"
                        type={showPasskey ? "text" : "password"}
                        className="tm-mono-input"
                        value={newPasskey}
                        onChange={(e) => {
                          setNewPasskey(e.target.value);
                          if (batchFieldErrors.newPasskey) {
                            setBatchFieldErrors((prev) => ({ ...prev, newPasskey: "" }));
                          }
                        }}
                        autoComplete="off"
                        autoCorrect="off"
                        autoCapitalize="none"
                        spellCheck={false}
                        aria-invalid={Boolean(batchFieldErrors.newPasskey)}
                        aria-describedby={batchFieldErrors.newPasskey ? newPasskeyErrId : undefined}
                        data-testid="batch-new-passkey-input"
                      />
                      <button
                        type="button"
                        className="btn-xs tm-passkey-toggle"
                        aria-pressed={showPasskey}
                        onClick={() => setShowPasskey((v) => !v)}
                        data-testid="batch-toggle-passkey-btn"
                      >
                        <svg width="13" height="13" viewBox="0 0 16 16" fill="none" aria-hidden="true">
                          <path
                            d="M1.5 8C2.8 5.2 5.2 3.8 8 3.8C10.8 3.8 13.2 5.2 14.5 8C13.2 10.8 10.8 12.2 8 12.2C5.2 12.2 2.8 10.8 1.5 8Z"
                            stroke="currentColor"
                            strokeWidth="1.3"
                          />
                          <circle cx="8" cy="8" r="2" stroke="currentColor" strokeWidth="1.3" />
                          {showPasskey && (
                            <path d="M3 13L13 3" stroke="currentColor" strokeWidth="1.3" strokeLinecap="round" />
                          )}
                        </svg>
                        <span>{showPasskey ? "Hide" : "Show"}</span>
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
                    list={domains.length > 0 ? domainListId : undefined}
                    className="tm-mono-input"
                    value={removeDomain}
                    onChange={(e) => {
                      setRemoveDomain(e.target.value);
                      if (batchFieldErrors.removeDomain) {
                        setBatchFieldErrors((prev) => ({ ...prev, removeDomain: "" }));
                      }
                    }}
                    placeholder="dead.tracker.example"
                    autoComplete="off"
                    spellCheck={false}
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

              <div className="tm-scope-bar">
                <label className="inline-check">
                  <input
                    type="checkbox"
                    checked={unregisteredOnly}
                    onChange={(e) => setUnregisteredOnly(e.target.checked)}
                    data-testid="batch-unregistered-only-checkbox"
                  />
                  <span>Only affect torrents currently flagged Unregistered</span>
                </label>
                <span className="tm-field-hint">
                  {unregisteredOnly ? "Scoped to unregistered torrents" : "All matching torrents"}
                </span>
              </div>
            </div>

            {batchError && (
              <p role="alert" className="tm-alert-banner" data-testid="batch-error-alert">
                {batchError}
              </p>
            )}

            {previewReport && (
              <div className="tm-preview-panel" data-testid="batch-preview-report">
                <div className="tm-preview-head">
                  <span className="tm-preview-title">
                    {previewReport.dry_run ? "Dry-Run Preview" : "Applied Summary"}:{" "}
                    <span className="tabular-nums">
                      {previewReport.updated_torrents} updated / {previewReport.matched_torrents} matched
                    </span>
                  </span>
                  <span className="tm-preview-stats tabular-nums">
                    <span className="tm-preview-stat-accent">
                      {previewReport.updated_torrents} changed
                    </span>
                    <span className="tm-preview-stat-slate">
                      {previewReport.unchanged_torrents} unchanged
                    </span>
                    {previewReport.skipped_errors > 0 && (
                      <span className="tm-preview-stat-crimson">
                        {previewReport.skipped_errors} skipped
                      </span>
                    )}
                  </span>
                </div>

                <div className="tm-diff-list">
                  {previewReport.changes.map((c) => (
                    <div
                      key={c.torrent_id}
                      className="tm-diff-row"
                      data-testid={`batch-change-row-${c.torrent_id}`}
                    >
                      <div className="tm-diff-row-head">
                        <div className="tm-diff-torrent" dir="ltr" title={safeDisplay(c.name)}>
                          <strong className="tm-diff-id tabular-nums">#{c.torrent_id}</strong>
                          <span>{safeDisplay(c.name)}</span>
                        </div>
                        <span
                          className={`tm-diff-status ${c.changed ? "is-changed" : "is-unchanged"}`}
                        >
                          {c.changed ? "will change" : "unchanged"}
                        </span>
                      </div>
                      <div className="tm-diff-urls">
                        <div className="tm-diff-line is-before" dir="ltr">
                          <span className="tm-diff-tag">Before:</span>
                          <code className="tm-diff-url">{renderSafeTrackerUrls(c.masked_before)}</code>
                        </div>
                        <div
                          className={`tm-diff-line is-after ${c.changed ? "is-changed" : "is-unchanged"}`}
                          dir="ltr"
                        >
                          <span className="tm-diff-tag">After:</span>
                          <code className="tm-diff-url">{renderSafeTrackerUrls(c.masked_after)}</code>
                        </div>
                      </div>
                    </div>
                  ))}
                </div>
              </div>
            )}
          </div>

          <div className="modal-footer tm-footer">
            <span className="tm-footer-note">
              {capabilities.canManageTrackers
                ? "Run a dry-run preview to verify masked URL diffs before applying."
                : "Read-only session scope."}
            </span>
            <div className="tm-footer-actions">
              <button type="button" className="btn-compact" onClick={onClose}>
                Close
              </button>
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
          </div>
        </form>
      )}

      {tab === "policies" && (
        <form
          noValidate
          className="tm-panel"
          role="tabpanel"
          aria-labelledby={`${tabBaseId}-policies`}
          onSubmit={(e) => void handleSavePolicy(e)}
          data-testid="tracker-policy-form"
        >
          <div className="tm-scroll" data-testid="tracker-policies-pane">
            {policies.length > 0 && (
              <div className="tm-policy-list">
                {policies.map((p) => {
                  const displayDom = safeDisplay(p.domain);
                  return (
                    <div
                      key={p.domain}
                      className="tm-policy-row"
                      data-testid={`tracker-policy-row-${p.domain}`}
                    >
                      <div className="tm-policy-info">
                        <strong className="tm-policy-domain" dir="ltr" title={displayDom}>
                          {displayDom}
                        </strong>
                        <span className="tm-policy-specs tabular-nums">{formatPolicySummary(p)}</span>
                      </div>
                      {capabilities.canManageTrackers && (
                        <div className="tm-row-actions">
                          <button
                            type="button"
                            className="btn-xs"
                            onClick={() => populatePolicyEditor(p.domain, p)}
                          >
                            Edit
                          </button>
                          <button
                            type="button"
                            className="btn-xs btn-danger"
                            onClick={() => void handleRemovePolicy(p.domain)}
                            disabled={policySaving}
                          >
                            Remove
                          </button>
                        </div>
                      )}
                    </div>
                  );
                })}
              </div>
            )}

            <div className="tm-card-section">
              <div className="field-label">
                <label htmlFor={policyDomainId}>Tracker Domain or Wildcard</label>
                <input
                  ref={policyDomainRef}
                  id={policyDomainId}
                  name="policy_domain"
                  type="text"
                  list={domains.length > 0 ? domainListId : undefined}
                  className="tm-mono-input"
                  value={policyDomain}
                  onChange={(e) => {
                    setPolicyDomain(e.target.value);
                    if (policyDomainError) setPolicyDomainError(null);
                  }}
                  placeholder="*.tracker.example"
                  autoComplete="off"
                  spellCheck={false}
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
                    className="tabular-nums"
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
                    className="tabular-nums"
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
                    className="tabular-nums"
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
                    className="tabular-nums"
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

              <div className="tm-scope-bar">
                <label className="inline-check">
                  <input
                    type="checkbox"
                    checked={applyExisting}
                    onChange={(e) => setApplyExisting(e.target.checked)}
                  />
                  <span>Apply immediately to existing matching torrents</span>
                </label>
              </div>
            </div>

            {policyError && (
              <p role="alert" className="tm-alert-banner">
                {policyError}
              </p>
            )}
          </div>

          <div className="modal-footer tm-footer">
            <span className="tm-footer-note tabular-nums">
              {policies.length} active polic{policies.length === 1 ? "y" : "ies"}
            </span>
            <div className="tm-footer-actions">
              <button type="button" className="btn-compact" onClick={onClose}>
                Close
              </button>
              <button
                type="submit"
                className="btn-primary"
                disabled={policySaving || !capabilities.canManageTrackers}
                data-testid="policy-save-btn"
              >
                {policySaving ? "Saving..." : "Save Domain Policy"}
              </button>
            </div>
          </div>
        </form>
      )}
    </ModalDialog>
  );
};
