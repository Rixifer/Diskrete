import React, { useCallback, useEffect, useId, useMemo, useRef, useState } from "react";
import { revealAndEscapeBidi } from "../security/filenameSafety";
import type { RbacCapabilities } from "../security/rbac";
import type { ControlTransport } from "../transport/ControlTransport";
import type {
  UpdateConfigPatch,
  UpdateInstallMethod,
  UpdateStatusSnapshot,
} from "../types/api";
import { formatBytes } from "../utils/format";
import "../styles/settings-updates.css";

export interface UpdatesSettingsSectionProps {
  transport: ControlTransport;
  capabilities: RbacCapabilities;
  canApplyInPlaceUpdate?: boolean;
  onSnapshotChange?: (snapshot: UpdateStatusSnapshot) => void;
  onNotify?: (message: string, tone?: "info" | "success" | "warn") => void;
}

export function supportsInPlaceArtifact(targetTriple: string, filename: string): boolean {
  const lower = filename.toLowerCase();
  if (targetTriple.includes("windows")) {
    return lower.endsWith(".exe");
  }
  if (targetTriple.includes("linux")) {
    return lower.endsWith(".appimage");
  }
  return false;
}

export function canInstallUpdateInPlace(
  snapshot: UpdateStatusSnapshot | null,
  filename: string | null | undefined,
  canApplyInPlaceUpdate?: boolean,
): boolean {
  if (!snapshot || !filename || snapshot.install_method !== "standalone") {
    return false;
  }
  if (canApplyInPlaceUpdate === false) {
    return false;
  }
  if (typeof window === "undefined" || !window.__BT_DESKTOP_BRIDGE__?.installVerifiedUpdate) {
    return false;
  }
  return supportsInPlaceArtifact(snapshot.target_triple, filename);
}

interface UpdatesDraft {
  autoCheckEnabled: boolean;
  checkIntervalHours: number;
  manifestUrlText: string;
}

const INTERVAL_OPTIONS: Array<{ hours: number; label: string }> = [
  { hours: 6, label: "Every 6 hours" },
  { hours: 12, label: "Every 12 hours" },
  { hours: 24, label: "Every 24 hours" },
  { hours: 72, label: "Every 3 days (72 hours)" },
  { hours: 168, label: "Every 7 days (168 hours)" },
];

const DEFAULT_DRAFT: UpdatesDraft = {
  autoCheckEnabled: false,
  checkIntervalHours: 24,
  manifestUrlText: "",
};

function hasControlChar(value: string): boolean {
  for (const ch of value) {
    const cp = ch.codePointAt(0) ?? 0;
    if (cp <= 0x1f || cp === 0x7f) {
      return true;
    }
  }
  return false;
}

function draftFromSnapshot(snap: UpdateStatusSnapshot): UpdatesDraft {
  return {
    autoCheckEnabled: snap.config.auto_check_enabled,
    checkIntervalHours: snap.config.check_interval_hours,
    manifestUrlText: snap.config.manifest_url ?? "",
  };
}

function validateManifestUrl(raw: string): string | null {
  const trimmed = raw.trim();
  if (!trimmed) {
    return null;
  }
  if (hasControlChar(trimmed) || revealAndEscapeBidi(trimmed).bidiMarkers.length > 0) {
    return "Manifest URL cannot contain control or BiDi override characters.";
  }
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return "Enter a valid HTTPS file URL for the release manifest.";
  }
  if (parsed.protocol !== "https:") {
    return "Manifest URL must use the HTTPS scheme.";
  }
  if (parsed.username || parsed.password) {
    return "Manifest URL cannot contain embedded credentials.";
  }
  if (!parsed.hostname) {
    return "Manifest URL must include a host name.";
  }
  if (parsed.pathname.endsWith("/")) {
    return "Manifest URL must point to a manifest JSON file rather than a directory.";
  }
  return null;
}

function formatInstallMethodLabel(method: UpdateInstallMethod): string {
  switch (method) {
    case "standalone":
      return "Standalone";
    case "flatpak":
      return "Flatpak";
    case "package_manager":
      return "Package manager";
  }
}

function formatLastChecked(unixSecs: number | null | undefined): string {
  if (!unixSecs || !Number.isFinite(unixSecs) || unixSecs <= 0) {
    return "Never";
  }
  return new Date(unixSecs * 1000).toLocaleString();
}

function defaultPackageHint(method: UpdateInstallMethod): string {
  if (method === "flatpak") {
    return "Installed via Flatpak. Update through your Flatpak software center or flatpak update.";
  }
  return "Installed via system package manager. Update using your OS package manager.";
}

const ShieldCheckIcon: React.FC = () => (
  <svg viewBox="0 0 16 16" width="13" height="13" fill="none" aria-hidden="true">
    <path
      d="M8 1.5L13 3.5V7.5C13 10.9 10.8 13.4 8 14.5C5.2 13.4 3 10.9 3 7.5V3.5L8 1.5Z"
      stroke="currentColor"
      strokeWidth="1.4"
      strokeLinejoin="round"
    />
    <path
      d="M5.6 8.1L7.2 9.7L10.5 6.3"
      stroke="currentColor"
      strokeWidth="1.4"
      strokeLinecap="round"
      strokeLinejoin="round"
    />
  </svg>
);

const AlertTriangleIcon: React.FC = () => (
  <svg viewBox="0 0 16 16" width="13" height="13" fill="none" aria-hidden="true">
    <path
      d="M8 2.2L14.2 13.2H1.8L8 2.2Z"
      stroke="currentColor"
      strokeWidth="1.4"
      strokeLinejoin="round"
    />
    <path d="M8 6.2V9.3" stroke="currentColor" strokeWidth="1.4" strokeLinecap="round" />
    <circle cx="8" cy="11.4" r="0.75" fill="currentColor" />
  </svg>
);

const CheckCircleIcon: React.FC = () => (
  <svg viewBox="0 0 16 16" width="13" height="13" fill="none" aria-hidden="true">
    <circle cx="8" cy="8" r="6" stroke="currentColor" strokeWidth="1.4" />
    <path
      d="M5.5 8.1L7.2 9.8L10.6 6.3"
      stroke="currentColor"
      strokeWidth="1.4"
      strokeLinecap="round"
      strokeLinejoin="round"
    />
  </svg>
);

const RefreshIcon: React.FC<{ spinning?: boolean }> = ({ spinning }) => (
  <svg
    viewBox="0 0 16 16"
    width="13"
    height="13"
    fill="none"
    className={`updates-btn-icon${spinning ? " is-spinning" : ""}`}
    aria-hidden="true"
  >
    <path
      d="M13.5 8A5.5 5.5 0 1 1 11.9 4.1M13.5 2.5V5.3H10.7"
      stroke="currentColor"
      strokeWidth="1.45"
      strokeLinecap="round"
      strokeLinejoin="round"
    />
  </svg>
);

export const UpdatesSettingsSection: React.FC<UpdatesSettingsSectionProps> = ({
  transport,
  capabilities,
  canApplyInPlaceUpdate,
  onSnapshotChange,
  onNotify,
}) => {
  const headingId = useId();
  const autoCheckId = useId();
  const autoCheckHelpId = useId();
  const intervalId = useId();
  const manifestUrlId = useId();
  const manifestUrlHelpId = useId();
  const manifestUrlErrId = useId();

  const manifestUrlRef = useRef<HTMLInputElement | null>(null);
  const mountedRef = useRef(true);
  const sessionEpochRef = useRef(0);
  const actionBusyRef = useRef(false);

  const [snapshot, setSnapshot] = useState<UpdateStatusSnapshot | null>(null);
  const [committedDraft, setCommittedDraft] = useState<UpdatesDraft>(DEFAULT_DRAFT);
  const [draft, setDraft] = useState<UpdatesDraft>(DEFAULT_DRAFT);
  const draftDirtyRef = useRef(false);
  const [manifestTouched, setManifestTouched] = useState(false);
  const [manifestError, setManifestError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [saving, setSaving] = useState(false);
  const [checking, setChecking] = useState(false);
  const [downloading, setDownloading] = useState(false);
  const [installing, setInstalling] = useState(false);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);
  const [statusMessage, setStatusMessage] = useState<string | null>(null);

  const applySnapshot = useCallback(
    (nextSnap: UpdateStatusSnapshot) => {
      const nextDraft = draftFromSnapshot(nextSnap);
      setSnapshot(nextSnap);
      setCommittedDraft(nextDraft);
      setDraft(nextDraft);
      setManifestTouched(false);
      setManifestError(null);
      onSnapshotChange?.(nextSnap);
    },
    [onSnapshotChange],
  );

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      sessionEpochRef.current += 1;
      actionBusyRef.current = false;
    };
  }, []);

  useEffect(() => {
    sessionEpochRef.current += 1;
    actionBusyRef.current = false;
    if (!capabilities.canManageUpdates || !transport.getUpdateStatus) {
      return;
    }
    const epoch = sessionEpochRef.current;
    let cancelled = false;
    setLoading(true);
    setLoadError(null);
    transport
      .getUpdateStatus()
      .then((nextSnap) => {
        if (!cancelled && mountedRef.current && sessionEpochRef.current === epoch) {
          applySnapshot(nextSnap);
        }
      })
      .catch((err: unknown) => {
        if (!cancelled && mountedRef.current && sessionEpochRef.current === epoch) {
          setLoadError(err instanceof Error ? err.message : "Failed to load update settings");
        }
      })
      .finally(() => {
        if (!cancelled && mountedRef.current && sessionEpochRef.current === epoch) {
          setLoading(false);
        }
      });
    return () => {
      cancelled = true;
    };
  }, [capabilities.canManageUpdates, transport, applySnapshot]);

  const isDirty = useMemo(() => {
    const urlChanged =
      capabilities.canConfigureUpdateSource &&
      draft.manifestUrlText.trim() !== committedDraft.manifestUrlText.trim();
    const dirty =
      draft.autoCheckEnabled !== committedDraft.autoCheckEnabled ||
      draft.checkIntervalHours !== committedDraft.checkIntervalHours ||
      urlChanged;
    draftDirtyRef.current = dirty;
    return dirty;
  }, [capabilities.canConfigureUpdateSource, draft, committedDraft]);

  const intervalChoices = useMemo(() => {
    const hasCurrent = INTERVAL_OPTIONS.some((opt) => opt.hours === draft.checkIntervalHours);
    if (hasCurrent) {
      return INTERVAL_OPTIONS;
    }
    return [
      ...INTERVAL_OPTIONS,
      { hours: draft.checkIntervalHours, label: `Every ${draft.checkIntervalHours} hours` },
    ].sort((a, b) => a.hours - b.hours);
  }, [draft.checkIntervalHours]);

  if (!capabilities.canManageUpdates) {
    return null;
  }

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault();
    setActionError(null);
    setStatusMessage(null);
    if (!transport.updateUpdateConfig) {
      setActionError("Update settings are unavailable on this transport.");
      return;
    }

    if (capabilities.canConfigureUpdateSource) {
      const urlErr = validateManifestUrl(draft.manifestUrlText);
      if (urlErr) {
        setManifestTouched(true);
        setManifestError(urlErr);
        manifestUrlRef.current?.focus();
        return;
      }
    }

    const patch: UpdateConfigPatch = {
      auto_check_enabled: draft.autoCheckEnabled,
      check_interval_hours: draft.checkIntervalHours,
    };
    if (capabilities.canConfigureUpdateSource) {
      const nextTrimmed = draft.manifestUrlText.trim();
      const prevTrimmed = committedDraft.manifestUrlText.trim();
      if (nextTrimmed !== prevTrimmed) {
        if (nextTrimmed) {
          patch.manifest_url = nextTrimmed;
        } else {
          patch.clear_manifest_url = true;
        }
      }
    }

    if (actionBusyRef.current) {
      return;
    }
    const epoch = sessionEpochRef.current;
    actionBusyRef.current = true;
    setSaving(true);
    try {
      const updated = await transport.updateUpdateConfig(patch);
      if (!mountedRef.current || sessionEpochRef.current !== epoch) {
        return;
      }
      applySnapshot(updated);
      setStatusMessage("Update settings saved.");
      onNotify?.("Update settings saved", "success");
    } catch (err) {
      if (!mountedRef.current || sessionEpochRef.current !== epoch) {
        return;
      }
      setActionError(err instanceof Error ? err.message : "Failed to save update settings");
    } finally {
      if (sessionEpochRef.current === epoch) {
        actionBusyRef.current = false;
      }
      if (mountedRef.current && sessionEpochRef.current === epoch) {
        setSaving(false);
      }
    }
  };

  const handleDiscard = () => {
    setDraft(committedDraft);
    setManifestTouched(false);
    setManifestError(null);
    setActionError(null);
    setStatusMessage(null);
  };

  const handleCheckNow = async () => {
    if (!transport.checkForUpdates || checking || actionBusyRef.current) {
      return;
    }
    const epoch = sessionEpochRef.current;
    actionBusyRef.current = true;
    setActionError(null);
    setStatusMessage(null);
    setChecking(true);
    try {
      const nextSnap = await transport.checkForUpdates();
      if (!mountedRef.current || sessionEpochRef.current !== epoch) {
        return;
      }
      const nextCommitted = draftFromSnapshot(nextSnap);
      setSnapshot(nextSnap);
      setCommittedDraft(nextCommitted);
      if (!draftDirtyRef.current) {
        setDraft(nextCommitted);
      }
      onSnapshotChange?.(nextSnap);
      if (nextSnap.last_error) {
        setActionError(nextSnap.last_error);
      } else if (nextSnap.candidate?.is_newer_than_current) {
        setStatusMessage(`Verified update ${nextSnap.candidate.version} is available.`);
      } else {
        setStatusMessage("You are running the latest verified release.");
      }
    } catch (err) {
      if (!mountedRef.current || sessionEpochRef.current !== epoch) {
        return;
      }
      setActionError(err instanceof Error ? err.message : "Release check failed");
    } finally {
      if (sessionEpochRef.current === epoch) {
        actionBusyRef.current = false;
      }
      if (mountedRef.current && sessionEpochRef.current === epoch) {
        setChecking(false);
      }
    }
  };

  const handleDownloadInstaller = async () => {
    if (
      !transport.downloadUpdate ||
      !snapshot?.candidate ||
      downloading ||
      installing ||
      actionBusyRef.current
    ) {
      return;
    }
    const epoch = sessionEpochRef.current;
    const targetArtifact =
      snapshot.candidate.recommended_artifact ?? snapshot.candidate.artifacts[0] ?? null;
    actionBusyRef.current = true;
    setActionError(null);
    setStatusMessage(null);
    setDownloading(true);
    try {
      const report = await transport.downloadUpdate(
        targetArtifact ? { artifact_filename: targetArtifact.filename } : {},
      );
      if (!mountedRef.current || sessionEpochRef.current !== epoch) {
        return;
      }
      setSnapshot((prev) => {
        if (!prev) return prev;
        return { ...prev, downloaded: report };
      });
      onSnapshotChange?.({ ...snapshot, downloaded: report });
      setStatusMessage(
        report.already_downloaded
          ? `Verified installer ${report.version} is already downloaded.`
          : `Downloaded and verified installer ${report.version}.`,
      );
      onNotify?.(`Verified installer ${report.version} ready`, "success");
    } catch (err) {
      if (!mountedRef.current || sessionEpochRef.current !== epoch) {
        return;
      }
      setActionError(err instanceof Error ? err.message : "Installer download failed");
    } finally {
      if (sessionEpochRef.current === epoch) {
        actionBusyRef.current = false;
      }
      if (mountedRef.current && sessionEpochRef.current === epoch) {
        setDownloading(false);
      }
    }
  };

  const applyVerifiedInstall = async (epoch: number) => {
    const bridge = typeof window !== "undefined" ? window.__BT_DESKTOP_BRIDGE__ : undefined;
    if (!bridge?.installVerifiedUpdate) {
      return;
    }
    setInstalling(true);
    try {
      setStatusMessage("Restarting Diskrete to apply verified update...");
      await bridge.installVerifiedUpdate();
    } catch (err) {
      if (!mountedRef.current || sessionEpochRef.current !== epoch) {
        return;
      }
      setStatusMessage(null);
      setActionError(err instanceof Error ? err.message : "Failed to apply verified update");
      setInstalling(false);
    }
  };

  const handleInstallAndRestart = async () => {
    if (!snapshot?.candidate || downloading || installing || actionBusyRef.current) {
      return;
    }
    const bridge = typeof window !== "undefined" ? window.__BT_DESKTOP_BRIDGE__ : undefined;
    if (!bridge?.installVerifiedUpdate) {
      return;
    }
    const epoch = sessionEpochRef.current;
    actionBusyRef.current = true;
    setActionError(null);
    setStatusMessage(null);

    try {
      const alreadyStaged =
        snapshot.downloaded?.verified && snapshot.downloaded.version === snapshot.candidate.version;
      if (!alreadyStaged) {
        if (!transport.downloadUpdate) {
          return;
        }
        const targetArtifact =
          snapshot.candidate.recommended_artifact ?? snapshot.candidate.artifacts[0] ?? null;
        setDownloading(true);
        try {
          const report = await transport.downloadUpdate(
            targetArtifact ? { artifact_filename: targetArtifact.filename } : {},
          );
          if (!mountedRef.current || sessionEpochRef.current !== epoch) {
            return;
          }
          setSnapshot((prev) => {
            if (!prev) return prev;
            return { ...prev, downloaded: report };
          });
          onSnapshotChange?.({ ...snapshot, downloaded: report });
        } catch (err) {
          if (!mountedRef.current || sessionEpochRef.current !== epoch) {
            return;
          }
          setActionError(err instanceof Error ? err.message : "Installer download failed");
          return;
        } finally {
          if (mountedRef.current && sessionEpochRef.current === epoch) {
            setDownloading(false);
          }
        }
      }

      if (!mountedRef.current || sessionEpochRef.current !== epoch) {
        return;
      }
      await applyVerifiedInstall(epoch);
    } finally {
      if (sessionEpochRef.current === epoch) {
        actionBusyRef.current = false;
      }
    }
  };

  const handleRestartToUpdate = async () => {
    if (downloading || installing || actionBusyRef.current) {
      return;
    }
    const epoch = sessionEpochRef.current;
    actionBusyRef.current = true;
    setActionError(null);
    setStatusMessage(null);
    try {
      await applyVerifiedInstall(epoch);
    } finally {
      if (sessionEpochRef.current === epoch) {
        actionBusyRef.current = false;
      }
    }
  };

  const handleRevealUpdatesFolder = () => {
    const bridge = typeof window !== "undefined" ? window.__BT_DESKTOP_BRIDGE__ : undefined;
    const rawPath = snapshot?.downloaded?.downloaded_path;
    if (!bridge?.revealPath || !rawPath) {
      return;
    }
    const epoch = sessionEpochRef.current;
    const safePath = revealAndEscapeBidi(rawPath).safeDisplayName;
    void bridge.revealPath(rawPath).then(
      () => {
        if (mountedRef.current && sessionEpochRef.current === epoch) {
          onNotify?.(`Opened ${safePath}`, "info");
        }
      },
      (err: unknown) => {
        if (mountedRef.current && sessionEpochRef.current === epoch) {
          const msg = err instanceof Error ? err.message : String(err);
          onNotify?.(`Could not open updates folder: ${msg}`, "warn");
        }
      },
    );
  };

  const installMethod = snapshot?.install_method ?? "standalone";
  const candidate = snapshot?.candidate ?? null;
  const recommendedArtifact =
    candidate?.recommended_artifact ?? candidate?.artifacts[0] ?? null;
  const downloaded = snapshot?.downloaded ?? null;
  const canRevealFolder =
    typeof window !== "undefined" && Boolean(window.__BT_DESKTOP_BRIDGE__?.revealPath);
  const canInPlaceForCandidate = canInstallUpdateInPlace(
    snapshot,
    recommendedArtifact?.filename,
    canApplyInPlaceUpdate,
  );
  const canInPlaceForDownloaded = canInstallUpdateInPlace(
    snapshot,
    downloaded?.filename,
    canApplyInPlaceUpdate,
  );
  const safeEffectiveManifestUrl = snapshot
    ? revealAndEscapeBidi(snapshot.effective_manifest_url).safeDisplayName
    : "";
  const hasCandidateAction = Boolean(
    candidate &&
      (candidate.is_newer_than_current || (installMethod === "standalone" && downloaded)),
  );
  const hasNotice = Boolean(
    loadError ||
      (snapshot?.last_error && !actionError) ||
      actionError ||
      statusMessage ||
      (snapshot && installMethod !== "standalone"),
  );

  return (
    <section
      className="updates-section"
      aria-labelledby={headingId}
      data-testid="updates-settings-section"
    >
      <div className="glass-card updates-glass-card">
        <div className="updates-card-head">
          <div className="updates-card-head-copy">
            <span className="updates-eyebrow">Verified Release Channel</span>
            <h3 id={headingId} className="updates-card-title">
              Software Updates
            </h3>
            <p className="updates-card-desc">
              Automatic release checks are off by default. Checks and downloads route through the
              active network compartment and verify Ed25519 signatures and SHA-256 digests.
            </p>
          </div>
          <button
            type="button"
            className={`${hasCandidateAction ? "btn-compact" : "btn-primary btn-compact"} updates-check-btn`}
            disabled={loading || checking || !transport.checkForUpdates}
            onClick={() => void handleCheckNow()}
            data-testid="updates-check-now-btn"
          >
            <RefreshIcon spinning={checking} />
            <span>{checking ? "Checking..." : "Check for Updates"}</span>
          </button>
        </div>

        {snapshot && (
          <dl className="updates-env-grid" data-testid="updates-environment-summary">
            <div className="updates-stat-tile">
              <dt className="updates-stat-label">Current version</dt>
              <dd className="updates-stat-value tabular-nums" data-testid="updates-current-version">
                {snapshot.current_version}
              </dd>
            </div>
            <div className="updates-stat-tile">
              <dt className="updates-stat-label">Target platform</dt>
              <dd className="updates-stat-mono" dir="ltr" data-testid="updates-target-triple">
                {snapshot.target_triple}
              </dd>
            </div>
            <div className="updates-stat-tile">
              <dt className="updates-stat-label">Install channel</dt>
              <dd className="updates-stat-value" data-testid="updates-install-method">
                {formatInstallMethodLabel(snapshot.install_method)}
              </dd>
            </div>
            <div className="updates-stat-tile">
              <dt className="updates-stat-label">Signing key</dt>
              <dd className="updates-stat-value">
                <span
                  className={`updates-inline-status ${snapshot.pinned_key_configured ? "is-ok" : "is-warn"}`}
                  data-testid="updates-pinned-key-status"
                >
                  {snapshot.pinned_key_configured ? <ShieldCheckIcon /> : <AlertTriangleIcon />}
                  <span>
                    {snapshot.pinned_key_configured
                      ? "Pinned Ed25519 key configured"
                      : "Pinned Ed25519 key missing"}
                  </span>
                </span>
              </dd>
            </div>

            <div className="updates-telemetry-strip">
              <div className="updates-telemetry-cell">
                <dt className="updates-stat-label">Last checked</dt>
                <dd className="tabular-nums" data-testid="updates-last-checked">
                  {formatLastChecked(snapshot.last_checked_unix_secs)}
                </dd>
              </div>
              <div className="updates-telemetry-cell">
                <dt className="updates-stat-label">Network route</dt>
                <dd>
                  <span
                    className={`updates-inline-status ${snapshot.compartment_ready ? "is-ok" : "is-warn"}`}
                    data-testid="updates-compartment-note"
                  >
                    {snapshot.compartment_ready ? <CheckCircleIcon /> : <AlertTriangleIcon />}
                    <span>
                      Active network compartment: {snapshot.compartment_mode} (
                      {snapshot.compartment_ready ? "ready" : "not ready"})
                    </span>
                  </span>
                </dd>
              </div>
            </div>

            <div className="updates-manifest-well">
              <dt className="updates-stat-label">Manifest source</dt>
              <dd>
                <code
                  dir="ltr"
                  className="updates-mono-value"
                  data-testid="updates-effective-manifest-url"
                >
                  {safeEffectiveManifestUrl}
                </code>
              </dd>
            </div>
          </dl>
        )}

        <form
          noValidate
          className="updates-form"
          aria-labelledby={headingId}
          onSubmit={(e) => void handleSave(e)}
          data-testid="updates-settings-form"
        >
          <div className="updates-toggle-row">
            <div className="updates-toggle-copy">
              <label htmlFor={autoCheckId} className="updates-field-title">
                Check for updates automatically
              </label>
              <p id={autoCheckHelpId} className="updates-field-desc">
                Off by default. Periodic checks route through the active network compartment and
                stage verified updates for standalone installs so you can apply them on restart.
              </p>
            </div>
            <div className="setting-control">
              <input
                id={autoCheckId}
                name="auto_check_enabled"
                type="checkbox"
                className="toggle-switch"
                aria-describedby={autoCheckHelpId}
                checked={draft.autoCheckEnabled}
                onChange={(e) => {
                  setStatusMessage(null);
                  setDraft((prev) => ({ ...prev, autoCheckEnabled: e.target.checked }));
                }}
                data-testid="updates-auto-check-toggle"
              />
            </div>
          </div>

          <div
            className={`updates-controls-grid${capabilities.canConfigureUpdateSource ? "" : " is-single-col"}`}
          >
            <div className="updates-field">
              <label htmlFor={intervalId}>Check interval</label>
              <select
                id={intervalId}
                name="check_interval_hours"
                className="tabular-nums"
                value={String(draft.checkIntervalHours)}
                onChange={(e) => {
                  const parsed = Number(e.target.value);
                  if (Number.isFinite(parsed)) {
                    setStatusMessage(null);
                    setDraft((prev) => ({ ...prev, checkIntervalHours: parsed }));
                  }
                }}
                data-testid="updates-interval-select"
              >
                {intervalChoices.map((opt) => (
                  <option key={opt.hours} value={String(opt.hours)}>
                    {opt.label}
                  </option>
                ))}
              </select>
            </div>

            {capabilities.canConfigureUpdateSource && (
              <div className="updates-field">
                <label htmlFor={manifestUrlId}>Custom manifest URL (optional)</label>
                <input
                  ref={manifestUrlRef}
                  id={manifestUrlId}
                  name="manifest_url"
                  type="url"
                  autoComplete="off"
                  autoCorrect="off"
                  autoCapitalize="none"
                  spellCheck={false}
                  placeholder="releases.example/release-manifest.json"
                  value={draft.manifestUrlText}
                  aria-invalid={manifestError ? "true" : "false"}
                  aria-describedby={
                    manifestError ? `${manifestUrlHelpId} ${manifestUrlErrId}` : manifestUrlHelpId
                  }
                  onChange={(e) => {
                    const nextVal = e.target.value;
                    setStatusMessage(null);
                    setDraft((prev) => ({ ...prev, manifestUrlText: nextVal }));
                    if (manifestError && !validateManifestUrl(nextVal)) {
                      setManifestError(null);
                    }
                  }}
                  onBlur={() => {
                    if (
                      manifestTouched ||
                      draft.manifestUrlText.trim() !== committedDraft.manifestUrlText.trim()
                    ) {
                      setManifestTouched(true);
                      setManifestError(validateManifestUrl(draft.manifestUrlText));
                    }
                  }}
                  data-testid="updates-manifest-url-input"
                />
                <span id={manifestUrlHelpId} className="updates-field-desc">
                  Leave blank to use the official release manifest. Must be an HTTPS file URL with a
                  detached .sig file alongside it.
                </span>
                {manifestError && (
                  <span
                    id={manifestUrlErrId}
                    className="updates-field-error"
                    data-testid="updates-manifest-url-error"
                  >
                    {manifestError}
                  </span>
                )}
              </div>
            )}
          </div>

          <div className="updates-form-footer">
            <span className={`updates-dirty-hint${isDirty ? " is-dirty" : ""}`}>
              {isDirty ? "Unsaved update preferences" : "Preferences saved"}
            </span>
            <div className="updates-actions-row">
              <button
                type="button"
                className="btn-compact"
                disabled={!isDirty || saving}
                onClick={handleDiscard}
                data-testid="updates-discard-btn"
              >
                Discard
              </button>
              <button
                type="submit"
                className={`btn-compact${isDirty ? " btn-primary" : ""}`}
                disabled={saving || !isDirty || !transport.updateUpdateConfig}
                data-testid="updates-save-btn"
              >
                {saving ? "Saving..." : "Save update settings"}
              </button>
            </div>
          </div>
        </form>
      </div>

      {hasNotice && (
        <>
          {loadError && (
            <div role="alert" className="updates-notice is-error" data-testid="updates-load-error">
              <span className="updates-notice-icon">
                <AlertTriangleIcon />
              </span>
              <span>{loadError}</span>
            </div>
          )}

          {snapshot?.last_error && !actionError && (
            <div role="alert" className="updates-notice is-error" data-testid="updates-last-error">
              <span className="updates-notice-icon">
                <AlertTriangleIcon />
              </span>
              <span>{snapshot.last_error}</span>
            </div>
          )}

          {actionError && (
            <div role="alert" className="updates-notice is-error" data-testid="updates-action-error">
              <span className="updates-notice-icon">
                <AlertTriangleIcon />
              </span>
              <span>{actionError}</span>
            </div>
          )}

          {statusMessage && (
            <div role="status" className="updates-notice is-success" data-testid="updates-status-msg">
              <span className="updates-notice-icon">
                <CheckCircleIcon />
              </span>
              <span>{statusMessage}</span>
            </div>
          )}

          {snapshot && installMethod !== "standalone" && (
            <div
              role="status"
              className="updates-notice is-warn"
              data-testid="updates-package-manager-hint"
            >
              <span className="updates-notice-icon">
                <AlertTriangleIcon />
              </span>
              <span>{snapshot.package_manager_hint ?? defaultPackageHint(installMethod)}</span>
            </div>
          )}
        </>
      )}

      {candidate && !candidate.is_newer_than_current && (
        <div className="glass-card updates-glass-card" data-testid="updates-up-to-date">
          <div className="updates-release-head">
            <div className="updates-card-head-copy">
              <span className="updates-eyebrow">Release Verification</span>
              <h4 className="updates-card-title tabular-nums">Up to date ({candidate.version})</h4>
              <p className="updates-release-meta tabular-nums">
                Installed version {snapshot?.current_version} matches the latest signed release{" "}
                {candidate.tag} ({candidate.published_at}).
              </p>
            </div>
            <span
              className={`updates-inline-status ${candidate.signature_verified ? "is-ok" : "is-warn"}`}
              data-testid="updates-signature-badge"
            >
              {candidate.signature_verified ? <ShieldCheckIcon /> : <AlertTriangleIcon />}
              <span>{candidate.signature_verified ? "Ed25519 verified" : "Unverified"}</span>
            </span>
          </div>
          {candidate.manifest_sha256 && (
            <div className="updates-digest-well">
              <div className="updates-digest-row">
                <span className="updates-stat-label">Manifest SHA-256</span>
                <code dir="ltr" className="updates-mono-value updates-sha256">
                  {candidate.manifest_sha256}
                </code>
              </div>
            </div>
          )}
        </div>
      )}

      {candidate && candidate.is_newer_than_current && (
        <div className="glass-card updates-glass-card" data-testid="updates-candidate-card">
          <div className="updates-release-head">
            <div className="updates-card-head-copy">
              <span className="updates-eyebrow">Available Release</span>
              <h4 className="updates-card-title tabular-nums">
                Release {candidate.version} ({candidate.tag})
              </h4>
              <div className="updates-release-meta tabular-nums">
                Published: {candidate.published_at}
                {candidate.seq != null ? ` · Seq #${candidate.seq}` : ""}
              </div>
            </div>
            <span
              className={`updates-inline-status ${candidate.signature_verified ? "is-ok" : "is-warn"}`}
              data-testid="updates-signature-badge"
            >
              {candidate.signature_verified ? <ShieldCheckIcon /> : <AlertTriangleIcon />}
              <span>{candidate.signature_verified ? "Ed25519 verified" : "Unverified"}</span>
            </span>
          </div>

          {recommendedArtifact && (
            <div className="updates-digest-well">
              <div className="updates-digest-row">
                <span className="updates-stat-label">Installer</span>
                <div className="updates-digest-inline">
                  <code
                    dir="ltr"
                    className="updates-mono-value"
                    data-testid="updates-artifact-filename"
                  >
                    {revealAndEscapeBidi(recommendedArtifact.filename).safeDisplayName}
                  </code>
                  <span
                    className="updates-artifact-size tabular-nums"
                    data-testid="updates-artifact-size"
                  >
                    ({formatBytes(recommendedArtifact.size_bytes)})
                  </span>
                </div>
              </div>
              <div className="updates-digest-row">
                <span className="updates-stat-label">SHA-256</span>
                <code
                  dir="ltr"
                  className="updates-mono-value updates-sha256"
                  data-testid="updates-artifact-sha256"
                >
                  {recommendedArtifact.sha256}
                </code>
              </div>
            </div>
          )}

          <div className="updates-notes-well" tabIndex={0} aria-label="Release verification details">
            <span className="updates-notes-title">Release &amp; Verification Summary</span>
            <ul className="updates-notes-list">
              <li className="updates-notes-item">
                <span className="updates-notes-key">Signed tag</span>
                <span className="updates-notes-val tabular-nums">{candidate.tag}</span>
              </li>
              <li className="updates-notes-item">
                <span className="updates-notes-key">Manifest SHA-256</span>
                <code dir="ltr" className="updates-mono-value updates-notes-val">
                  {candidate.manifest_sha256}
                </code>
              </li>
              {snapshot?.min_seq != null && (
                <li className="updates-notes-item">
                  <span className="updates-notes-key">Anti-rollback floor</span>
                  <span className="updates-notes-val tabular-nums">
                    Seq #{snapshot.min_seq} minimum
                  </span>
                </li>
              )}
              <li className="updates-notes-item">
                <span className="updates-notes-key">Verification</span>
                <span className="updates-notes-val">
                  Detached Ed25519 signature and artifact SHA-256 verified before install
                </span>
              </li>
            </ul>
          </div>

          {(downloading || installing) && (
            <div className="updates-progress-well">
              <div className="updates-progress-head">
                <span className="updates-progress-label">
                  {installing
                    ? "Applying verified update and restarting..."
                    : "Downloading and verifying installer..."}
                </span>
                <span className="updates-progress-metrics tabular-nums">
                  {recommendedArtifact ? formatBytes(recommendedArtifact.size_bytes) : "In progress"}
                </span>
              </div>
              <progress
                className="updates-progress-bar"
                aria-label="Update download and verification progress"
              />
            </div>
          )}

          {installMethod === "standalone" && recommendedArtifact && (
            <div className="updates-actions-row">
              {canInPlaceForCandidate ? (
                <>
                  <button
                    type="button"
                    className="btn-primary btn-compact"
                    disabled={downloading || installing || !transport.downloadUpdate}
                    onClick={() => void handleInstallAndRestart()}
                    data-testid="updates-install-now-btn"
                  >
                    {installing
                      ? "Restarting..."
                      : downloading
                        ? "Downloading..."
                        : "Update and restart"}
                  </button>
                  <button
                    type="button"
                    className="btn-compact"
                    disabled={downloading || installing || !transport.downloadUpdate}
                    onClick={() => void handleDownloadInstaller()}
                    data-testid="updates-download-btn"
                  >
                    {downloading ? "Downloading..." : "Download only"}
                  </button>
                </>
              ) : (
                <button
                  type="button"
                  className="btn-primary btn-compact"
                  disabled={downloading || installing || !transport.downloadUpdate}
                  onClick={() => void handleDownloadInstaller()}
                  data-testid="updates-download-btn"
                >
                  {downloading ? "Downloading..." : "Download verified installer"}
                </button>
              )}
            </div>
          )}
        </div>
      )}

      {installMethod === "standalone" && downloaded && (
        <div className="glass-card updates-glass-card" data-testid="updates-downloaded-card">
          <div className="updates-release-head">
            <div className="updates-card-head-copy">
              <span className="updates-eyebrow">
                {canInPlaceForDownloaded && downloaded.verified
                  ? "Ready to Restart"
                  : "Staged Installer"}
              </span>
              <h4 className="updates-card-title tabular-nums">
                Installer ready ({downloaded.version})
              </h4>
              <div className="updates-release-meta tabular-nums">
                {revealAndEscapeBidi(downloaded.filename).safeDisplayName} (
                {formatBytes(downloaded.size_bytes)})
              </div>
            </div>
            <span
              className={`updates-inline-status ${downloaded.verified ? "is-ok" : "is-warn"}`}
              data-testid="updates-download-verified-badge"
            >
              {downloaded.verified ? <CheckCircleIcon /> : <AlertTriangleIcon />}
              <span>{downloaded.verified ? "SHA-256 verified" : "Verification pending"}</span>
            </span>
          </div>

          <div className={`updates-progress-well${downloaded.verified ? " is-verified" : ""}`}>
            <div className="updates-progress-head">
              <span className="updates-progress-label">
                {downloaded.verified ? "Staged & verified" : "Verification pending"}
              </span>
              <span className="updates-progress-metrics tabular-nums">
                {formatBytes(downloaded.size_bytes)} · {downloaded.verified ? "100%" : "Pending"}
              </span>
            </div>
            <progress
              className={`updates-progress-bar${downloaded.verified ? " is-verified" : ""}`}
              value={downloaded.verified ? 100 : 75}
              max={100}
              aria-label="Staged installer verification status"
            />
          </div>

          <div className="updates-digest-well">
            <div className="updates-digest-row">
              <span className="updates-stat-label">Saved to</span>
              <code
                dir="ltr"
                className="updates-mono-value"
                data-testid="updates-downloaded-path"
              >
                {revealAndEscapeBidi(downloaded.downloaded_path).safeDisplayName}
              </code>
            </div>
            <div className="updates-digest-row">
              <span className="updates-stat-label">SHA-256</span>
              <code dir="ltr" className="updates-mono-value updates-sha256">
                {downloaded.sha256}
              </code>
            </div>
          </div>

          <p className="updates-security-note">
            {canInPlaceForDownloaded
              ? "Diskrete verifies the Ed25519 signature and SHA-256 digest before applying. Restarting installs the update in place and reopens Diskrete."
              : "Diskrete verifies the file digest before saving and never executes installers automatically."}
          </p>

          {(canInPlaceForDownloaded || canRevealFolder) && (
            <div className="updates-actions-row">
              {canInPlaceForDownloaded && downloaded.verified && (
                <button
                  type="button"
                  className="btn-primary btn-compact"
                  disabled={downloading || installing}
                  onClick={() => void handleRestartToUpdate()}
                  data-testid="updates-restart-apply-btn"
                >
                  {installing ? "Restarting..." : "Restart to update"}
                </button>
              )}
              {canRevealFolder && (
                <button
                  type="button"
                  className="btn-compact"
                  disabled={installing}
                  onClick={handleRevealUpdatesFolder}
                  data-testid="updates-reveal-folder-btn"
                >
                  Open updates folder
                </button>
              )}
            </div>
          )}
        </div>
      )}

      {snapshot && !candidate && !downloaded && !loading && !loadError && (
        <div className="glass-card updates-glass-card">
          <div className="updates-card-head-copy">
            <span className="updates-eyebrow">Release Status</span>
            <h4 className="updates-card-title">No release manifest loaded yet</h4>
            <p className="updates-idle-note">
              Select Check for Updates above to fetch and verify the latest signed release manifest
              through your active network compartment.
            </p>
          </div>
        </div>
      )}
    </section>
  );
};
