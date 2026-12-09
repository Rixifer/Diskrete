import React, { useState } from "react";
import type { FilenameSafetyReport, TorrentContextProfile } from "../security/filenameSafety";

export interface ExecutableWarningBannerProps {
  flaggedFiles: FilenameSafetyReport[];
  contextProfile?: TorrentContextProfile;
}

const STANDARD_INSTALLER_EXTS = new Set([
  ".exe",
  ".msi",
  ".dmg",
  ".appimage",
  ".dll",
  ".iso",
  ".img",
  ".deb",
  ".rpm",
  ".pkg",
  ".apk",
]);

function isHighRiskEntry(
  report: FilenameSafetyReport,
  contextProfile: TorrentContextProfile,
): boolean {
  if (report.hasBidiOverride || report.hasDoubleExtensionSpoof) {
    return true;
  }
  if (!report.hasDangerousExtension) {
    return false;
  }
  if (contextProfile === "media") {
    return true;
  }
  const ext = (report.matchedExtension ?? "").toLowerCase();
  return !STANDARD_INSTALLER_EXTS.has(ext);
}

export const ExecutableWarningBanner: React.FC<ExecutableWarningBannerProps> = ({
  flaggedFiles,
  contextProfile = "mixed",
}) => {
  const [dismissedKey, setDismissedKey] = useState<string | null>(null);

  if (flaggedFiles.length === 0) {
    return null;
  }

  const hasBidi = flaggedFiles.some((f) => f.hasBidiOverride);
  const hasDoubleExt = flaggedFiles.some((f) => f.hasDoubleExtensionSpoof);
  const isHighRisk = flaggedFiles.some((f) => isHighRiskEntry(f, contextProfile));
  const bannerKey = flaggedFiles.map((f) => f.raw).join("|");

  if (!isHighRisk) {
    if (dismissedKey === bannerKey) {
      return null;
    }
    const previewNames = flaggedFiles
      .slice(0, 2)
      .map((f) => f.safeDisplayName)
      .join(", ");
    const suffix = flaggedFiles.length > 2 ? ` +${flaggedFiles.length - 2}` : "";
    return (
      <div
        role="status"
        data-testid="executable-warning-banner"
        className="calm-notice-strip"
      >
        <div className="calm-notice-body">
          <span className="calm-notice-dot" aria-hidden="true" />
          <span>
            Software package (<code className="mono-calm">{previewNames}</code>
            {suffix}) — scan locally in Files if unsure.
          </span>
        </div>
        <button
          type="button"
          className="btn-xs btn-ghost"
          onClick={() => setDismissedKey(bannerKey)}
          aria-label="Dismiss executable notice"
        >
          Dismiss
        </button>
      </div>
    );
  }

  return (
    <div
      role="alert"
      data-testid="executable-warning-banner"
      className="danger-banner"
    >
      <div className="danger-banner-title">
        <strong>Security Warning:</strong>{" "}
        {hasBidi
          ? "Spoofed Unicode BiDi override and/or executable files detected"
          : hasDoubleExt
            ? "Double-extension spoofed executable files detected"
            : contextProfile === "media"
              ? "Unexpected executable or script detected inside a media torrent"
              : "Potentially dangerous executable or script files detected"}
      </div>
      <p className="danger-banner-desc">
        {flaggedFiles.length} {flaggedFiles.length === 1 ? "file" : "files"} flagged. Check each
        file carefully before opening. Hidden direction characters are shown visibly so filenames
        cannot disguise their true type.
      </p>
      <ul className="danger-banner-list">
        {flaggedFiles.slice(0, 6).map((item, idx) => (
          <li key={`${item.raw}-${idx}`} dir="ltr">
            <code className="mono-danger">{item.safeDisplayName}</code>
            {" — "}
            <span>{item.reasons.join("; ")}</span>
          </li>
        ))}
      </ul>
    </div>
  );
};
