import "../styles/settings-lifecycle.css";
import React, { useCallback, useEffect, useId, useMemo, useRef, useState } from "react";
import { revealAndEscapeBidi } from "../security/filenameSafety";
import type { RbacCapabilities } from "../security/rbac";
import type { ControlTransport } from "../transport/ControlTransport";
import type { LifecycleConfig, LifecycleStatusSnapshot } from "../types/api";
import { formatBytes } from "../utils/format";

export interface LifecycleSettingsSectionProps {
  transport: ControlTransport;
  capabilities: RbacCapabilities;
  onOpenOrphanSweeper?: () => void;
  onNotify?: (message: string, tone?: "info" | "success" | "warn") => void;
}

type SpaceUnit = "GiB" | "MiB";
type LifecycleFieldKey = "minFree" | "resumeFree" | "unregisteredTag" | "graceSecs";

interface LifecycleDraft {
  enabled: boolean;
  unit: SpaceUnit;
  minFreeText: string;
  resumeFreeText: string;
  unregisteredTag: string;
  graceSecsText: string;
}

const MIB_BYTES = 1024 * 1024;
const GIB_BYTES = 1024 * 1024 * 1024;
const DEFAULT_GRACE_SECS = 300;

function hasControlChar(value: string): boolean {
  for (const ch of value) {
    const cp = ch.codePointAt(0) ?? 0;
    if (cp <= 0x1f || cp === 0x7f) {
      return true;
    }
  }
  return false;
}

function chooseUnitForConfig(cfg: LifecycleConfig): SpaceUnit {
  const vals = [cfg.min_free_bytes, cfg.resume_free_bytes].filter(
    (v): v is number => typeof v === "number" && v > 0,
  );
  if (vals.some((v) => v < GIB_BYTES || v % GIB_BYTES !== 0)) {
    return "MiB";
  }
  return "GiB";
}

function formatBytesInUnit(bytes: number | null | undefined, unit: SpaceUnit): string {
  if (bytes === null || bytes === undefined) return "";
  const divisor = unit === "GiB" ? GIB_BYTES : MIB_BYTES;
  const scaled = bytes / divisor;
  if (Number.isInteger(scaled)) {
    return String(scaled);
  }
  return String(Number(scaled.toFixed(3)));
}

function draftFromConfig(cfg: LifecycleConfig): LifecycleDraft {
  const unit = chooseUnitForConfig(cfg);
  return {
    enabled: cfg.enabled,
    unit,
    minFreeText: formatBytesInUnit(cfg.min_free_bytes, unit),
    resumeFreeText: formatBytesInUnit(cfg.resume_free_bytes, unit),
    unregisteredTag: cfg.unregistered_tag ?? "",
    graceSecsText: String(cfg.unregistered_grace_secs ?? DEFAULT_GRACE_SECS),
  };
}

function parseSpaceBytes(
  raw: string,
  unit: SpaceUnit,
): { ok: true; value: number | null } | { ok: false; error: string } {
  const trimmed = raw.trim();
  if (!trimmed) {
    return { ok: true, value: null };
  }
  const num = Number(trimmed);
  if (!Number.isFinite(num) || num < 0) {
    return { ok: false, error: `Enter a non-negative ${unit} value or leave blank.` };
  }
  const bytes = Math.round(num * (unit === "GiB" ? GIB_BYTES : MIB_BYTES));
  if (!Number.isSafeInteger(bytes) || bytes < 0) {
    return { ok: false, error: `Value exceeds maximum safe ${unit} limit.` };
  }
  return { ok: true, value: bytes };
}

function validateTag(raw: string): string | null {
  const trimmed = raw.trim();
  if (!trimmed) return null;
  if (new TextEncoder().encode(trimmed).length > 64) {
    return "Tag must be 64 UTF-8 bytes or fewer.";
  }
  if (trimmed.includes(",")) {
    return "Tag cannot contain commas.";
  }
  if (hasControlChar(trimmed) || revealAndEscapeBidi(trimmed).bidiMarkers.length > 0) {
    return "Tag cannot contain control or BiDi override characters.";
  }
  return null;
}

function parseGraceSecs(raw: string): { ok: true; value: number } | { ok: false; error: string } {
  const trimmed = raw.trim();
  if (!/^\d+$/.test(trimmed)) {
    return { ok: false, error: "Grace window must be a non-negative whole number of seconds." };
  }
  const parsed = Number(trimmed);
  if (!Number.isSafeInteger(parsed)) {
    return { ok: false, error: "Grace window is too large." };
  }
  return { ok: true, value: parsed };
}

function validateLifecycleDraft(draft: LifecycleDraft): {
  errors: Partial<Record<LifecycleFieldKey, string>>;
  config: LifecycleConfig | null;
} {
  const errors: Partial<Record<LifecycleFieldKey, string>> = {};
  const minParsed = parseSpaceBytes(draft.minFreeText, draft.unit);
  if (!minParsed.ok) {
    errors.minFree = minParsed.error;
  }
  const resParsed = parseSpaceBytes(draft.resumeFreeText, draft.unit);
  if (!resParsed.ok) {
    errors.resumeFree = resParsed.error;
  } else if (resParsed.value !== null) {
    if (minParsed.ok && minParsed.value === null) {
      errors.resumeFree = "Resume threshold requires a minimum free space threshold.";
    } else if (minParsed.ok && minParsed.value !== null && resParsed.value < minParsed.value) {
      errors.resumeFree = "Resume threshold must be greater than or equal to minimum free space.";
    }
  }
  const tagError = validateTag(draft.unregisteredTag);
  if (tagError) {
    errors.unregisteredTag = tagError;
  }
  const graceParsed = parseGraceSecs(draft.graceSecsText);
  if (!graceParsed.ok) {
    errors.graceSecs = graceParsed.error;
  }

  if (Object.keys(errors).length > 0 || !minParsed.ok || !resParsed.ok || !graceParsed.ok) {
    return { errors, config: null };
  }
  const trimmedTag = draft.unregisteredTag.trim();
  return {
    errors: {},
    config: {
      enabled: draft.enabled,
      min_free_bytes: minParsed.value,
      resume_free_bytes: resParsed.value,
      unregistered_tag: trimmedTag ? trimmedTag : null,
      unregistered_grace_secs: graceParsed.value,
    },
  };
}

export const LifecycleSettingsSection: React.FC<LifecycleSettingsSectionProps> = ({
  transport,
  capabilities,
  onOpenOrphanSweeper,
  onNotify,
}) => {
  const headingId = useId();
  const orphanHeadingId = useId();
  const enabledId = useId();
  const unitId = useId();
  const minFreeId = useId();
  const minFreeErrId = useId();
  const resumeFreeId = useId();
  const resumeFreeErrId = useId();
  const resumeHelpId = useId();
  const tagId = useId();
  const tagErrId = useId();
  const graceId = useId();
  const graceErrId = useId();

  const minFreeRef = useRef<HTMLInputElement | null>(null);
  const resumeFreeRef = useRef<HTMLInputElement | null>(null);
  const unregisteredTagRef = useRef<HTMLInputElement | null>(null);
  const graceSecsRef = useRef<HTMLInputElement | null>(null);

  const [snapshot, setSnapshot] = useState<LifecycleStatusSnapshot | null>(null);
  const [committedDraft, setCommittedDraft] = useState<LifecycleDraft>(() =>
    draftFromConfig({
      enabled: false,
      min_free_bytes: null,
      resume_free_bytes: null,
      unregistered_tag: null,
      unregistered_grace_secs: DEFAULT_GRACE_SECS,
    }),
  );
  const [draft, setDraft] = useState<LifecycleDraft>(committedDraft);
  const [touched, setTouched] = useState<Partial<Record<LifecycleFieldKey, boolean>>>({});
  const [fieldErrors, setFieldErrors] = useState<Partial<Record<LifecycleFieldKey, string>>>({});
  const [loading, setLoading] = useState(false);
  const [saving, setSaving] = useState(false);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [submitError, setSubmitError] = useState<string | null>(null);
  const [statusMessage, setStatusMessage] = useState<string | null>(null);

  const applyLoadedSnapshot = useCallback((nextSnap: LifecycleStatusSnapshot) => {
    const nextDraft = draftFromConfig(nextSnap.config);
    setSnapshot(nextSnap);
    setCommittedDraft(nextDraft);
    setDraft(nextDraft);
    setTouched({});
    setFieldErrors({});
  }, []);

  const refreshStatus = useCallback(async () => {
    if (!capabilities.canManageLifecycle || !transport.getLifecycleStatus) {
      return;
    }
    setLoading(true);
    setLoadError(null);
    try {
      const nextSnap = await transport.getLifecycleStatus();
      applyLoadedSnapshot(nextSnap);
    } catch (err) {
      setLoadError(err instanceof Error ? err.message : "Failed to load lifecycle rules");
    } finally {
      setLoading(false);
    }
  }, [capabilities.canManageLifecycle, transport, applyLoadedSnapshot]);

  useEffect(() => {
    if (!capabilities.canManageLifecycle || !transport.getLifecycleStatus) {
      return;
    }
    let cancelled = false;
    setLoading(true);
    setLoadError(null);
    transport
      .getLifecycleStatus()
      .then((nextSnap) => {
        if (!cancelled) {
          applyLoadedSnapshot(nextSnap);
        }
      })
      .catch((err: unknown) => {
        if (!cancelled) {
          setLoadError(err instanceof Error ? err.message : "Failed to load lifecycle rules");
        }
      })
      .finally(() => {
        if (!cancelled) {
          setLoading(false);
        }
      });
    return () => {
      cancelled = true;
    };
  }, [capabilities.canManageLifecycle, transport, applyLoadedSnapshot]);

  const isDirty = useMemo(() => {
    return (
      draft.enabled !== committedDraft.enabled ||
      draft.unit !== committedDraft.unit ||
      draft.minFreeText.trim() !== committedDraft.minFreeText.trim() ||
      draft.resumeFreeText.trim() !== committedDraft.resumeFreeText.trim() ||
      draft.unregisteredTag.trim() !== committedDraft.unregisteredTag.trim() ||
      draft.graceSecsText.trim() !== committedDraft.graceSecsText.trim()
    );
  }, [draft, committedDraft]);

  const validateSingleField = (key: LifecycleFieldKey, nextDraft: LifecycleDraft) => {
    if (!touched[key]) return;
    const { errors } = validateLifecycleDraft(nextDraft);
    setFieldErrors((prev) => ({
      ...prev,
      [key]: errors[key],
    }));
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setSubmitError(null);
    setStatusMessage(null);
    if (!capabilities.canManageLifecycle || !transport.updateLifecycleConfig) {
      setSubmitError("Lifecycle automation requires Desktop UI or Admin access.");
      return;
    }

    const { errors, config } = validateLifecycleDraft(draft);
    if (!config || Object.keys(errors).length > 0) {
      setFieldErrors(errors);
      setTouched({
        minFree: true,
        resumeFree: true,
        unregisteredTag: true,
        graceSecs: true,
      });
      const focusOrder: Array<[LifecycleFieldKey, React.RefObject<HTMLInputElement | null>]> = [
        ["minFree", minFreeRef],
        ["resumeFree", resumeFreeRef],
        ["unregisteredTag", unregisteredTagRef],
        ["graceSecs", graceSecsRef],
      ];
      for (const [key, ref] of focusOrder) {
        if (errors[key]) {
          ref.current?.focus();
          break;
        }
      }
      return;
    }

    setSaving(true);
    try {
      const updated = await transport.updateLifecycleConfig(config);
      applyLoadedSnapshot(updated);
      setStatusMessage("Lifecycle rules applied.");
      onNotify?.("Lifecycle rules saved", "success");
    } catch (err) {
      setSubmitError(err instanceof Error ? err.message : "Failed to apply lifecycle rules");
    } finally {
      setSaving(false);
    }
  };

  const handleDiscard = () => {
    setDraft(committedDraft);
    setTouched({});
    setFieldErrors({});
    setSubmitError(null);
    setStatusMessage(null);
  };

  if (!capabilities.canManageLifecycle) {
    return (
      <section
        className="lifecycle-section"
        aria-labelledby={headingId}
        data-testid="lifecycle-settings-section"
      >
        <div className="glass-card lifecycle-card lifecycle-rbac-card">
          <div className="lifecycle-head-copy">
            <span className="lifecycle-eyebrow">Automation Safeguards</span>
            <h3 id={headingId} className="lifecycle-title">
              Lifecycle Rules &amp; Disk Safeguards
            </h3>
          </div>
          <div role="status" className="lifecycle-rbac-notice" data-testid="lifecycle-rbac-denied">
            <svg
              aria-hidden="true"
              className="lifecycle-icon"
              viewBox="0 0 16 16"
              fill="none"
              stroke="currentColor"
              strokeWidth="1.5"
              strokeLinecap="round"
              strokeLinejoin="round"
            >
              <rect x="3" y="7" width="10" height="7" rx="1.5" />
              <path d="M5 7V5a3 3 0 0 1 6 0v2" />
            </svg>
            <span>
              Lifecycle automation rules and orphan file sweeping require Desktop UI or Admin
              access.
            </span>
          </div>
        </div>
      </section>
    );
  }

  const lowSpaceCount = snapshot?.paused_for_low_space.length ?? 0;
  const unregisteredCount = snapshot ? Object.keys(snapshot.tagged_unregistered).length : 0;
  const rulesEnabled = snapshot ? snapshot.config.enabled : draft.enabled;

  return (
    <section
      className="lifecycle-section"
      aria-labelledby={headingId}
      data-testid="lifecycle-settings-section"
    >
      <div className="glass-card lifecycle-card">
        <div className="lifecycle-card-head">
          <div className="lifecycle-head-copy">
            <span className="lifecycle-eyebrow">Automation Safeguards</span>
            <h3 id={headingId} className="lifecycle-title">
              Lifecycle Rules &amp; Disk Safeguards
            </h3>
            <p className="lifecycle-subtitle">
              Pause downloads on low disk space with hysteresis auto-resume, quarantine-tag
              unregistered trackers after a grace delay, and review orphan files safely.
            </p>
          </div>
          <div className="lifecycle-head-actions">
            <button
              type="button"
              className="btn-xs lifecycle-refresh-btn"
              disabled={loading}
              onClick={() => void refreshStatus()}
              data-testid="lifecycle-refresh-btn"
            >
              <svg
                aria-hidden="true"
                className="lifecycle-icon"
                viewBox="0 0 16 16"
                fill="none"
                stroke="currentColor"
                strokeWidth="1.5"
                strokeLinecap="round"
                strokeLinejoin="round"
              >
                <path d="M13.5 8a5.5 5.5 0 1 1-1.4-3.65" />
                <path d="M13.5 2.5v3h-3" />
              </svg>
              <span>{loading ? "Refreshing..." : "Refresh"}</span>
            </button>
          </div>
        </div>

        <div className="lifecycle-summary-bar" data-testid="lifecycle-status-summary">
          <div
            className={`lifecycle-stat-chip tabular-nums ${lowSpaceCount > 0 ? "is-warn" : ""}`}
            data-testid="lifecycle-low-space-count"
          >
            <svg
              aria-hidden="true"
              className="lifecycle-icon"
              viewBox="0 0 16 16"
              fill="none"
              stroke="currentColor"
              strokeWidth="1.5"
              strokeLinecap="round"
              strokeLinejoin="round"
            >
              <rect x="2" y="3" width="12" height="10" rx="2" />
              <path d="M2 9.5h12" />
              <circle cx="11.2" cy="11.3" r="0.6" fill="currentColor" stroke="none" />
            </svg>
            <span>Low-space paused: {lowSpaceCount}</span>
          </div>

          <div
            className={`lifecycle-stat-chip tabular-nums ${unregisteredCount > 0 ? "is-warn" : ""}`}
            data-testid="lifecycle-unregistered-count"
          >
            <svg
              aria-hidden="true"
              className="lifecycle-icon"
              viewBox="0 0 16 16"
              fill="none"
              stroke="currentColor"
              strokeWidth="1.5"
              strokeLinecap="round"
              strokeLinejoin="round"
            >
              <path d="M2.5 8.2V3.5a1 1 0 0 1 1-1h4.7l5.3 5.3a1.2 1.2 0 0 1 0 1.7l-4 4a1.2 1.2 0 0 1-1.7 0L2.5 8.2Z" />
              <circle cx="5.5" cy="5.5" r="0.7" fill="currentColor" stroke="none" />
            </svg>
            <span>Unregistered tagged: {unregisteredCount}</span>
          </div>

          <div className={`lifecycle-stat-chip ${rulesEnabled ? "is-active" : "is-standby"}`}>
            <svg
              aria-hidden="true"
              className="lifecycle-icon"
              viewBox="0 0 16 16"
              fill="none"
              stroke="currentColor"
              strokeWidth="1.5"
              strokeLinecap="round"
              strokeLinejoin="round"
            >
              <circle cx="8" cy="8" r="5.5" />
              <path d="M5.7 8.2 7.3 9.8l3.2-3.4" />
            </svg>
            <span>Monitor: {rulesEnabled ? "Armed" : "Standby"}</span>
          </div>
        </div>

        {snapshot && snapshot.paused_for_low_space.length > 0 && (
          <div className="lifecycle-alert-list is-warn" data-testid="lifecycle-low-space-list">
            {snapshot.paused_for_low_space.map((rec) => {
              const safePath = revealAndEscapeBidi(rec.save_path).safeDisplayName;
              return (
                <div key={rec.torrent_id} dir="ltr" className="lifecycle-low-space-item">
                  <span>
                    Torrent #{rec.torrent_id} paused at{" "}
                    <span className="lifecycle-low-space-path">{safePath}</span>
                  </span>
                  <span className="lifecycle-low-space-metric tabular-nums">
                    {formatBytes(rec.observed_available_bytes)} free /{" "}
                    {formatBytes(rec.min_free_bytes)} min
                  </span>
                </div>
              );
            })}
          </div>
        )}

        {loadError && (
          <div
            role="alert"
            className="lifecycle-alert-box is-error"
            data-testid="lifecycle-load-error"
          >
            {loadError}
          </div>
        )}

        <form
          noValidate
          className="lifecycle-form"
          aria-labelledby={headingId}
          onSubmit={(e) => void handleSubmit(e)}
          data-testid="lifecycle-settings-form"
        >
          <div className={`lifecycle-master-toggle ${draft.enabled ? "is-enabled" : ""}`}>
            <div className="lifecycle-toggle-meta">
              <label htmlFor={enabledId} className="lifecycle-toggle-label">
                Enable Lifecycle Rules
              </label>
              <p className="lifecycle-toggle-desc">
                Evaluate free-space thresholds and unregistered-tracker tagging periodically.
              </p>
            </div>
            <div className="setting-control">
              <input
                id={enabledId}
                name="enabled"
                type="checkbox"
                className="toggle-switch"
                checked={draft.enabled}
                onChange={(e) => {
                  setStatusMessage(null);
                  setDraft((prev) => ({ ...prev, enabled: e.target.checked }));
                }}
                data-testid="lifecycle-enabled-checkbox"
              />
            </div>
          </div>

          <div className="lifecycle-rule-card">
            <div className="lifecycle-rule-head">
              <div className="lifecycle-rule-heading">
                <h4 className="lifecycle-rule-title">
                  <svg
                    aria-hidden="true"
                    className="lifecycle-icon"
                    viewBox="0 0 16 16"
                    fill="none"
                    stroke="currentColor"
                    strokeWidth="1.5"
                    strokeLinecap="round"
                    strokeLinejoin="round"
                  >
                    <path d="M2.5 11.5h11" />
                    <path d="M4 8.5v3" />
                    <path d="M8 5v6.5" />
                    <path d="M12 3v8.5" />
                  </svg>
                  <span>Disk Space &amp; Hysteresis Thresholds</span>
                </h4>
                <p className="lifecycle-rule-desc">
                  Pause active transfers below the floor and resume once free space recovers past
                  the hysteresis ceiling.
                </p>
              </div>
              <div className="lifecycle-unit-control">
                <label htmlFor={unitId} className="lifecycle-unit-label">
                  Threshold Unit
                </label>
                <select
                  id={unitId}
                  name="free_space_unit"
                  className="lifecycle-unit-select tabular-nums"
                  value={draft.unit}
                  onChange={(e) => {
                    const nextUnit = e.target.value as SpaceUnit;
                    setStatusMessage(null);
                    setDraft((prev) => ({ ...prev, unit: nextUnit }));
                    setFieldErrors((prev) => ({
                      ...prev,
                      minFree: undefined,
                      resumeFree: undefined,
                    }));
                  }}
                  data-testid="lifecycle-unit-select"
                >
                  <option value="GiB">GiB</option>
                  <option value="MiB">MiB</option>
                </select>
              </div>
            </div>

            <div className="lifecycle-field-grid">
              <div className={`lifecycle-field ${fieldErrors.minFree ? "has-error" : ""}`}>
                <label htmlFor={minFreeId} className="lifecycle-field-label">
                  Minimum Free Space ({draft.unit}, optional)
                </label>
                <div className="lifecycle-input-well">
                  <input
                    ref={minFreeRef}
                    id={minFreeId}
                    name="min_free_value"
                    type="text"
                    inputMode="decimal"
                    className="lifecycle-input has-unit tabular-nums"
                    value={draft.minFreeText}
                    placeholder="Blank = disabled"
                    aria-invalid={fieldErrors.minFree ? "true" : "false"}
                    aria-describedby={fieldErrors.minFree ? minFreeErrId : undefined}
                    onChange={(e) => {
                      const nextVal = e.target.value;
                      setStatusMessage(null);
                      const nextDraft = { ...draft, minFreeText: nextVal };
                      setDraft(nextDraft);
                      if (fieldErrors.minFree || fieldErrors.resumeFree) {
                        const recheck = validateLifecycleDraft(nextDraft);
                        setFieldErrors((errs) => ({
                          ...errs,
                          minFree: errs.minFree && !recheck.errors.minFree ? undefined : errs.minFree,
                          resumeFree:
                            errs.resumeFree && !recheck.errors.resumeFree
                              ? undefined
                              : errs.resumeFree,
                        }));
                      }
                    }}
                    onBlur={() => {
                      setTouched((prev) => ({ ...prev, minFree: true }));
                      const { errors } = validateLifecycleDraft(draft);
                      setFieldErrors((prev) => ({ ...prev, minFree: errors.minFree }));
                    }}
                    data-testid="lifecycle-min-free-input"
                  />
                  <span className="lifecycle-unit-suffix" aria-hidden="true">
                    {draft.unit}
                  </span>
                </div>
                {fieldErrors.minFree && (
                  <span
                    id={minFreeErrId}
                    className="lifecycle-field-error"
                    data-testid="lifecycle-min-free-error"
                  >
                    {fieldErrors.minFree}
                  </span>
                )}
              </div>

              <div className={`lifecycle-field ${fieldErrors.resumeFree ? "has-error" : ""}`}>
                <label htmlFor={resumeFreeId} className="lifecycle-field-label">
                  Resume Free Space ({draft.unit}, optional)
                </label>
                <div className="lifecycle-input-well">
                  <input
                    ref={resumeFreeRef}
                    id={resumeFreeId}
                    name="resume_free_value"
                    type="text"
                    inputMode="decimal"
                    className="lifecycle-input has-unit tabular-nums"
                    value={draft.resumeFreeText}
                    placeholder="Must be >= minimum"
                    aria-invalid={fieldErrors.resumeFree ? "true" : "false"}
                    aria-describedby={
                      fieldErrors.resumeFree ? `${resumeHelpId} ${resumeFreeErrId}` : resumeHelpId
                    }
                    onChange={(e) => {
                      const nextVal = e.target.value;
                      setStatusMessage(null);
                      const nextDraft = { ...draft, resumeFreeText: nextVal };
                      setDraft(nextDraft);
                      if (fieldErrors.resumeFree) {
                        const recheck = validateLifecycleDraft(nextDraft);
                        setFieldErrors((errs) => ({
                          ...errs,
                          resumeFree:
                            errs.resumeFree && !recheck.errors.resumeFree
                              ? undefined
                              : errs.resumeFree,
                        }));
                      }
                    }}
                    onBlur={() => {
                      setTouched((prev) => ({ ...prev, resumeFree: true }));
                      const { errors } = validateLifecycleDraft(draft);
                      setFieldErrors((prev) => ({ ...prev, resumeFree: errors.resumeFree }));
                    }}
                    data-testid="lifecycle-resume-free-input"
                  />
                  <span className="lifecycle-unit-suffix" aria-hidden="true">
                    {draft.unit}
                  </span>
                </div>
                <span id={resumeHelpId} className="lifecycle-field-hint">
                  Hysteresis prevents pause/resume thrashing near the low-space boundary.
                </span>
                {fieldErrors.resumeFree && (
                  <span
                    id={resumeFreeErrId}
                    className="lifecycle-field-error"
                    data-testid="lifecycle-resume-free-error"
                  >
                    {fieldErrors.resumeFree}
                  </span>
                )}
              </div>
            </div>
          </div>

          <div className="lifecycle-rule-card">
            <div className="lifecycle-rule-head">
              <div className="lifecycle-rule-heading">
                <h4 className="lifecycle-rule-title">
                  <svg
                    aria-hidden="true"
                    className="lifecycle-icon"
                    viewBox="0 0 16 16"
                    fill="none"
                    stroke="currentColor"
                    strokeWidth="1.5"
                    strokeLinecap="round"
                    strokeLinejoin="round"
                  >
                    <path d="M8 2.2 13 4.4v3.4c0 3.1-2.1 5.4-5 6-2.9-.6-5-2.9-5-6V4.4L8 2.2Z" />
                    <path d="M8 5.6v3" />
                    <circle cx="8" cy="10.7" r="0.6" fill="currentColor" stroke="none" />
                  </svg>
                  <span>Unregistered Tracker Quarantine</span>
                </h4>
                <p className="lifecycle-rule-desc">
                  Tag torrents whose tracker reports unregistered after the configured grace window
                  elapses.
                </p>
              </div>
            </div>

            <div className="lifecycle-field-grid">
              <div className={`lifecycle-field ${fieldErrors.unregisteredTag ? "has-error" : ""}`}>
                <label htmlFor={tagId} className="lifecycle-field-label">
                  Unregistered Tracker Tag (optional)
                </label>
                <div className="lifecycle-input-well">
                  <input
                    ref={unregisteredTagRef}
                    id={tagId}
                    name="unregistered_tag"
                    type="text"
                    className="lifecycle-input"
                    value={draft.unregisteredTag}
                    autoCorrect="off"
                    autoCapitalize="none"
                    spellCheck={false}
                    placeholder="e.g. unreg-quarantine"
                    aria-invalid={fieldErrors.unregisteredTag ? "true" : "false"}
                    aria-describedby={fieldErrors.unregisteredTag ? tagErrId : undefined}
                    onChange={(e) => {
                      const nextVal = e.target.value;
                      setStatusMessage(null);
                      const nextDraft = { ...draft, unregisteredTag: nextVal };
                      setDraft(nextDraft);
                      if (fieldErrors.unregisteredTag && !validateTag(nextVal)) {
                        setFieldErrors((prev) => ({ ...prev, unregisteredTag: undefined }));
                      }
                    }}
                    onBlur={() => {
                      setTouched((prev) => ({ ...prev, unregisteredTag: true }));
                      validateSingleField("unregisteredTag", draft);
                    }}
                    data-testid="lifecycle-unregistered-tag-input"
                  />
                </div>
                {fieldErrors.unregisteredTag && (
                  <span
                    id={tagErrId}
                    className="lifecycle-field-error"
                    data-testid="lifecycle-tag-error"
                  >
                    {fieldErrors.unregisteredTag}
                  </span>
                )}
              </div>

              <div className={`lifecycle-field ${fieldErrors.graceSecs ? "has-error" : ""}`}>
                <label htmlFor={graceId} className="lifecycle-field-label">
                  Unregistered Tracker Grace Window (seconds)
                </label>
                <div className="lifecycle-input-well">
                  <input
                    ref={graceSecsRef}
                    id={graceId}
                    name="unregistered_grace_secs"
                    type="text"
                    inputMode="numeric"
                    className="lifecycle-input has-unit tabular-nums"
                    value={draft.graceSecsText}
                    aria-invalid={fieldErrors.graceSecs ? "true" : "false"}
                    aria-describedby={fieldErrors.graceSecs ? graceErrId : undefined}
                    onChange={(e) => {
                      const nextVal = e.target.value;
                      setStatusMessage(null);
                      setDraft((prev) => ({ ...prev, graceSecsText: nextVal }));
                      if (fieldErrors.graceSecs && parseGraceSecs(nextVal).ok) {
                        setFieldErrors((prev) => ({ ...prev, graceSecs: undefined }));
                      }
                    }}
                    onBlur={() => {
                      setTouched((prev) => ({ ...prev, graceSecs: true }));
                      const { errors } = validateLifecycleDraft(draft);
                      setFieldErrors((prev) => ({ ...prev, graceSecs: errors.graceSecs }));
                    }}
                    data-testid="lifecycle-grace-secs-input"
                  />
                  <span className="lifecycle-unit-suffix" aria-hidden="true">
                    sec
                  </span>
                </div>
                {fieldErrors.graceSecs && (
                  <span
                    id={graceErrId}
                    className="lifecycle-field-error"
                    data-testid="lifecycle-grace-error"
                  >
                    {fieldErrors.graceSecs}
                  </span>
                )}
              </div>
            </div>
          </div>

          {submitError && (
            <div
              role="alert"
              className="lifecycle-alert-box is-error"
              data-testid="lifecycle-error-banner"
            >
              {submitError}
            </div>
          )}

          {statusMessage && (
            <div
              role="status"
              className="lifecycle-alert-box is-success"
              data-testid="lifecycle-status-msg"
            >
              {statusMessage}
            </div>
          )}

          <div className="lifecycle-form-footer">
            <span className={`lifecycle-dirty-state ${isDirty ? "" : "is-clean"}`}>
              {isDirty ? (
                <>
                  <span className="lifecycle-dirty-dot" aria-hidden="true" />
                  <span>Unsaved rule changes</span>
                </>
              ) : (
                <span>Rules match active daemon configuration</span>
              )}
            </span>

            <div className="lifecycle-actions-row">
              <button
                type="button"
                className="btn-compact"
                disabled={!isDirty || saving}
                onClick={handleDiscard}
                data-testid="lifecycle-cancel-btn"
              >
                Discard
              </button>
              <button
                type="submit"
                className="btn-primary btn-compact"
                disabled={saving || !isDirty || !transport.updateLifecycleConfig}
                data-testid="lifecycle-apply-btn"
              >
                {saving ? "Applying..." : "Apply Lifecycle Rules"}
              </button>
            </div>
          </div>
        </form>
      </div>

      {onOpenOrphanSweeper && (
        <div
          className="glass-card lifecycle-orphan-card"
          role="region"
          aria-labelledby={orphanHeadingId}
        >
          <div className="lifecycle-orphan-copy">
            <span className="lifecycle-eyebrow">Orphan File Sweeper</span>
            <h4 id={orphanHeadingId} className="lifecycle-title">
              Reclaim Orphaned Disk Space
            </h4>
            <p className="lifecycle-subtitle">
              Quarantine-first policy: scans approved download folders for untracked files, isolates
              candidates into .diskrete-quarantine before deletion, and requires a scan token.
            </p>
          </div>
          <button
            type="button"
            className="btn-compact lifecycle-orphan-trigger"
            onClick={onOpenOrphanSweeper}
            data-testid="open-orphan-sweeper-btn"
          >
            <svg
              aria-hidden="true"
              className="lifecycle-icon"
              viewBox="0 0 16 16"
              fill="none"
              stroke="currentColor"
              strokeWidth="1.5"
              strokeLinecap="round"
              strokeLinejoin="round"
            >
              <path d="M3 5h10l-.8 8.2a1 1 0 0 1-1 .8H4.8a1 1 0 0 1-1-.8L3 5Z" />
              <path d="M2 5h12" />
              <path d="M6 5V3.5a1 1 0 0 1 1-1h2a1 1 0 0 1 1 1V5" />
            </svg>
            <span>Scan &amp; Sweep Orphan Files...</span>
          </button>
        </div>
      )}
    </section>
  );
};
