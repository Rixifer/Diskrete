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

export interface UpdatesSettingsSectionProps {
  transport: ControlTransport;
  capabilities: RbacCapabilities;
  onNotify?: (message: string, tone?: "info" | "success" | "warn") => void;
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

export const UpdatesSettingsSection: React.FC<UpdatesSettingsSectionProps> = ({
  transport,
  capabilities,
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

  const [snapshot, setSnapshot] = useState<UpdateStatusSnapshot | null>(null);
  const [committedDraft, setCommittedDraft] = useState<UpdatesDraft>(DEFAULT_DRAFT);
  const [draft, setDraft] = useState<UpdatesDraft>(DEFAULT_DRAFT);
  const [manifestTouched, setManifestTouched] = useState(false);
  const [manifestError, setManifestError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [saving, setSaving] = useState(false);
  const [checking, setChecking] = useState(false);
  const [downloading, setDownloading] = useState(false);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);
  const [statusMessage, setStatusMessage] = useState<string | null>(null);

  const applySnapshot = useCallback((nextSnap: UpdateStatusSnapshot) => {
    const nextDraft = draftFromSnapshot(nextSnap);
    setSnapshot(nextSnap);
    setCommittedDraft(nextDraft);
    setDraft(nextDraft);
    setManifestTouched(false);
    setManifestError(null);
  }, []);

  useEffect(() => {
    if (!capabilities.canManageUpdates || !transport.getUpdateStatus) {
      return;
    }
    let cancelled = false;
    setLoading(true);
    setLoadError(null);
    transport
      .getUpdateStatus()
      .then((nextSnap) => {
        if (!cancelled) {
          applySnapshot(nextSnap);
        }
      })
      .catch((err: unknown) => {
        if (!cancelled) {
          setLoadError(err instanceof Error ? err.message : "Failed to load update settings");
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
  }, [capabilities.canManageUpdates, transport, applySnapshot]);

  const isDirty = useMemo(() => {
    const urlChanged =
      capabilities.canConfigureUpdateSource &&
      draft.manifestUrlText.trim() !== committedDraft.manifestUrlText.trim();
    return (
      draft.autoCheckEnabled !== committedDraft.autoCheckEnabled ||
      draft.checkIntervalHours !== committedDraft.checkIntervalHours ||
      urlChanged
    );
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

    setSaving(true);
    try {
      const updated = await transport.updateUpdateConfig(patch);
      applySnapshot(updated);
      setStatusMessage("Update settings saved.");
      onNotify?.("Update settings saved", "success");
    } catch (err) {
      setActionError(err instanceof Error ? err.message : "Failed to save update settings");
    } finally {
      setSaving(false);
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
    if (!transport.checkForUpdates || checking) {
      return;
    }
    setActionError(null);
    setStatusMessage(null);
    setChecking(true);
    try {
      const nextSnap = await transport.checkForUpdates();
      setSnapshot(nextSnap);
      setCommittedDraft(draftFromSnapshot(nextSnap));
      setDraft(draftFromSnapshot(nextSnap));
      if (nextSnap.last_error) {
        setActionError(nextSnap.last_error);
      } else if (nextSnap.candidate?.is_newer_than_current) {
        setStatusMessage(`Verified update ${nextSnap.candidate.version} is available.`);
      } else {
        setStatusMessage("You are running the latest verified release.");
      }
    } catch (err) {
      setActionError(err instanceof Error ? err.message : "Release check failed");
    } finally {
      setChecking(false);
    }
  };

  const handleDownloadInstaller = async () => {
    if (!transport.downloadUpdate || !snapshot?.candidate || downloading) {
      return;
    }
    const targetArtifact =
      snapshot.candidate.recommended_artifact ?? snapshot.candidate.artifacts[0] ?? null;
    setActionError(null);
    setStatusMessage(null);
    setDownloading(true);
    try {
      const report = await transport.downloadUpdate(
        targetArtifact ? { artifact_filename: targetArtifact.filename } : {},
      );
      setSnapshot((prev) => (prev ? { ...prev, downloaded: report } : prev));
      setStatusMessage(
        report.already_downloaded
          ? `Verified installer ${report.version} is already downloaded.`
          : `Downloaded and verified installer ${report.version}.`,
      );
      onNotify?.(`Verified installer ${report.version} ready`, "success");
    } catch (err) {
      setActionError(err instanceof Error ? err.message : "Installer download failed");
    } finally {
      setDownloading(false);
    }
  };

  const handleRevealUpdatesFolder = () => {
    const bridge = typeof window !== "undefined" ? window.__BT_DESKTOP_BRIDGE__ : undefined;
    const rawPath = snapshot?.downloaded?.downloaded_path;
    if (!bridge?.revealPath || !rawPath) {
      return;
    }
    const safePath = revealAndEscapeBidi(rawPath).safeDisplayName;
    void bridge.revealPath(rawPath).then(
      () => onNotify?.(`Opened ${safePath}`, "info"),
      (err: unknown) => {
        const msg = err instanceof Error ? err.message : String(err);
        onNotify?.(`Could not open updates folder: ${msg}`, "warn");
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
  const safeEffectiveManifestUrl = snapshot
    ? revealAndEscapeBidi(snapshot.effective_manifest_url).safeDisplayName
    : "";

  return (
    <section
      className="appearance-block updates-card"
      aria-labelledby={headingId}
      data-testid="updates-settings-section"
    >
      <div className="schedule-card-head">
        <div>
          <h3 id={headingId} className="setting-label">
            Software Updates
          </h3>
          <p className="setting-desc">
            Automatic release checks are off by default. Checks and downloads route through the
            active network compartment and verify Ed25519 signatures and SHA-256 digests.
          </p>
        </div>
        <button
          type="button"
          className="btn-compact"
          disabled={loading || checking || !transport.checkForUpdates}
          onClick={() => void handleCheckNow()}
          data-testid="updates-check-now-btn"
        >
          {checking ? "Checking..." : "Check now"}
        </button>
      </div>

      {snapshot && (
        <dl className="updates-meta-grid" data-testid="updates-environment-summary">
          <div className="updates-meta-item">
            <dt className="updates-meta-label">Current version</dt>
            <dd data-testid="updates-current-version">{snapshot.current_version}</dd>
          </div>
          <div className="updates-meta-item">
            <dt className="updates-meta-label">Target platform</dt>
            <dd className="updates-mono-value" dir="ltr" data-testid="updates-target-triple">
              {snapshot.target_triple}
            </dd>
          </div>
          <div className="updates-meta-item">
            <dt className="updates-meta-label">Install channel</dt>
            <dd data-testid="updates-install-method">
              {formatInstallMethodLabel(snapshot.install_method)}
            </dd>
          </div>
          <div className="updates-meta-item">
            <dt className="updates-meta-label">Signing key</dt>
            <dd>
              <span
                className={`badge ${snapshot.pinned_key_configured ? "badge-pass" : "badge-warn"}`}
                data-testid="updates-pinned-key-status"
              >
                {snapshot.pinned_key_configured
                  ? "Pinned Ed25519 key configured"
                  : "Pinned Ed25519 key missing"}
              </span>
            </dd>
          </div>
          <div className="updates-meta-item">
            <dt className="updates-meta-label">Last checked</dt>
            <dd data-testid="updates-last-checked">
              {formatLastChecked(snapshot.last_checked_unix_secs)}
            </dd>
          </div>
          <div className="updates-meta-item">
            <dt className="updates-meta-label">Network route</dt>
            <dd data-testid="updates-compartment-note">
              Active network compartment: {snapshot.compartment_mode} (
              {snapshot.compartment_ready ? "ready" : "not ready"})
            </dd>
          </div>
          <div className="updates-meta-item updates-meta-wide">
            <dt className="updates-meta-label">Manifest source</dt>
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

      {loadError && (
        <div role="alert" className="error-banner" data-testid="updates-load-error">
          {loadError}
        </div>
      )}

      {snapshot?.last_error && !actionError && (
        <div role="alert" className="error-banner" data-testid="updates-last-error">
          {snapshot.last_error}
        </div>
      )}

      {actionError && (
        <div role="alert" className="error-banner" data-testid="updates-action-error">
          {actionError}
        </div>
      )}

      {statusMessage && (
        <div role="status" className="success-banner" data-testid="updates-status-msg">
          {statusMessage}
        </div>
      )}

      {snapshot && installMethod !== "standalone" && (
        <div role="status" className="warn-banner" data-testid="updates-package-manager-hint">
          {snapshot.package_manager_hint ?? defaultPackageHint(installMethod)}
        </div>
      )}

      {candidate && !candidate.is_newer_than_current && (
        <div className="create-result-card" data-testid="updates-up-to-date">
          <div className="updates-candidate-head">
            <strong>Up to date ({candidate.version})</strong>
            <span
              className={`badge ${candidate.signature_verified ? "badge-pass" : "badge-warn"}`}
              data-testid="updates-signature-badge"
            >
              {candidate.signature_verified ? "Ed25519 verified" : "Unverified"}
            </span>
          </div>
          <p className="setting-desc">
            Installed version {snapshot?.current_version} matches the latest signed release{" "}
            {candidate.tag} ({candidate.published_at}).
          </p>
        </div>
      )}

      {candidate && candidate.is_newer_than_current && (
        <div className="create-result-card" data-testid="updates-candidate-card">
          <div className="updates-candidate-head">
            <div>
              <strong>
                Release {candidate.version} ({candidate.tag})
              </strong>
              <div className="muted-text">Published: {candidate.published_at}</div>
            </div>
            <span
              className={`badge ${candidate.signature_verified ? "badge-pass" : "badge-warn"}`}
              data-testid="updates-signature-badge"
            >
              {candidate.signature_verified ? "Ed25519 verified" : "Unverified"}
            </span>
          </div>

          {recommendedArtifact && (
            <div className="updates-candidate-meta">
              <div>
                Installer:{" "}
                <code
                  dir="ltr"
                  className="updates-mono-value"
                  data-testid="updates-artifact-filename"
                >
                  {revealAndEscapeBidi(recommendedArtifact.filename).safeDisplayName}
                </code>{" "}
                <span className="muted-text" data-testid="updates-artifact-size">
                  ({formatBytes(recommendedArtifact.size_bytes)})
                </span>
              </div>
              <div>
                SHA-256:{" "}
                <code
                  dir="ltr"
                  className="updates-mono-value"
                  data-testid="updates-artifact-sha256"
                >
                  {recommendedArtifact.sha256}
                </code>
              </div>
            </div>
          )}

          {installMethod === "standalone" && recommendedArtifact && (
            <div className="lifecycle-actions-row">
              <button
                type="button"
                className="btn-primary btn-compact"
                disabled={downloading || !transport.downloadUpdate}
                onClick={() => void handleDownloadInstaller()}
                data-testid="updates-download-btn"
              >
                {downloading ? "Downloading..." : "Download verified installer"}
              </button>
            </div>
          )}
        </div>
      )}

      {installMethod === "standalone" && downloaded && (
        <div className="create-result-card" data-testid="updates-downloaded-card">
          <div className="updates-candidate-head">
            <div>
              <strong>Installer ready ({downloaded.version})</strong>
              <div className="muted-text">
                {revealAndEscapeBidi(downloaded.filename).safeDisplayName} (
                {formatBytes(downloaded.size_bytes)})
              </div>
            </div>
            <span
              className={`badge ${downloaded.verified ? "badge-pass" : "badge-warn"}`}
              data-testid="updates-download-verified-badge"
            >
              {downloaded.verified ? "SHA-256 verified" : "Verification pending"}
            </span>
          </div>
          <div className="updates-candidate-meta">
            <div>
              Saved to:{" "}
              <code dir="ltr" className="updates-mono-value" data-testid="updates-downloaded-path">
                {revealAndEscapeBidi(downloaded.downloaded_path).safeDisplayName}
              </code>
            </div>
            <div>
              SHA-256:{" "}
              <code dir="ltr" className="updates-mono-value">
                {downloaded.sha256}
              </code>
            </div>
            <p className="muted-text">
              Diskrete verifies the file digest before saving and never executes installers
              automatically.
            </p>
          </div>
          {canRevealFolder && (
            <div className="lifecycle-actions-row">
              <button
                type="button"
                className="btn-compact"
                onClick={handleRevealUpdatesFolder}
                data-testid="updates-reveal-folder-btn"
              >
                Open updates folder
              </button>
            </div>
          )}
        </div>
      )}

      <form
        noValidate
        className="lifecycle-form"
        aria-labelledby={headingId}
        onSubmit={(e) => void handleSave(e)}
        data-testid="updates-settings-form"
      >
        <div className="setting-row">
          <div className="setting-meta">
            <label htmlFor={autoCheckId} className="setting-label">
              Check for updates automatically
            </label>
            <p id={autoCheckHelpId} className="setting-desc">
              Off by default. Periodic manifest checks route through the active network compartment.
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

        <div className="field-label">
          <label htmlFor={intervalId}>Check interval</label>
          <select
            id={intervalId}
            name="check_interval_hours"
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
          <div className="field-label">
            <label htmlFor={manifestUrlId}>Custom manifest URL (optional)</label>
            <span id={manifestUrlHelpId} className="muted-text">
              Leave blank to use the official release manifest. Must be an HTTPS file URL with a
              detached .sig file alongside it.
            </span>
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
            {manifestError && (
              <span
                id={manifestUrlErrId}
                className="field-error"
                data-testid="updates-manifest-url-error"
              >
                {manifestError}
              </span>
            )}
          </div>
        )}

        <div className="lifecycle-actions-row">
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
            className="btn-primary btn-compact"
            disabled={saving || !isDirty || !transport.updateUpdateConfig}
            data-testid="updates-save-btn"
          >
            {saving ? "Saving..." : "Save update settings"}
          </button>
        </div>
      </form>
    </section>
  );
};
