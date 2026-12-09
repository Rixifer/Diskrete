import type { RbacScope, TorrentView } from "../types/api";

export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return "0 B";
  const units = ["B", "KB", "MB", "GB", "TB"];
  let value = bytes;
  let unitIdx = 0;
  while (value >= 1024 && unitIdx < units.length - 1) {
    value /= 1024;
    unitIdx += 1;
  }
  const decimals = unitIdx === 0 ? 0 : value >= 100 ? 1 : 2;
  return `${value.toFixed(decimals)} ${units[unitIdx] ?? "B"}`;
}

export function formatCompactBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return "0 B";
  const units = ["B", "KB", "MB", "GB", "TB"];
  let value = bytes;
  let unitIdx = 0;
  while (value >= 1024 && unitIdx < units.length - 1) {
    value /= 1024;
    unitIdx += 1;
  }
  if (unitIdx === 0 || value >= 100) {
    return `${value.toFixed(0)} ${units[unitIdx] ?? "B"}`;
  }
  const formatted = value.toFixed(1).replace(/\.0$/, "");
  return `${formatted} ${units[unitIdx] ?? "B"}`;
}

export function formatProgressRatio(torrent: TorrentView): string {
  if (isMetadataPending(torrent) && torrent.total_size <= 0) {
    return "Pending";
  }
  let downloaded = 0;
  if (torrent.is_finished || torrent.progress_ppm >= 1_000_000) {
    downloaded = torrent.total_size;
  } else if (torrent.left_bytes > 0) {
    downloaded = Math.max(0, torrent.total_size - torrent.left_bytes);
  } else {
    downloaded = Math.round(
      (torrent.total_size * Math.max(0, Math.min(1_000_000, torrent.progress_ppm))) / 1_000_000,
    );
  }
  return `${formatCompactBytes(downloaded)} / ${formatCompactBytes(torrent.total_size)}`;
}

export function formatProgressPercent(progressPpm: number): string {
  const clamped = Math.max(0, Math.min(1_000_000, progressPpm));
  return `${(clamped / 10_000).toFixed(1)}%`;
}

export function formatUiStateLabel(state: string): string {
  switch (state) {
    case "fetching_metadata":
      return "Metadata";
    case "downloading":
      return "Downloading";
    case "seeding":
      return "Seeding";
    case "completed":
      return "Completed";
    case "paused":
      return "Paused";
    case "checking":
      return "Checking";
    case "queued":
      return "Queued";
    case "error":
      return "Error";
    default: {
      const cleaned = state.replace(/_/g, " ").trim();
      return cleaned ? cleaned.charAt(0).toUpperCase() + cleaned.slice(1) : "";
    }
  }
}

export function isMetadataPending(torrent: TorrentView): boolean {
  return !torrent.metadata_known || torrent.ui_state === "fetching_metadata";
}

export function formatTorrentSize(torrent: TorrentView): { primary: string; sub: string } {
  if (isMetadataPending(torrent) && torrent.total_size <= 0) {
    return { primary: "—", sub: "Pending" };
  }
  const primary = formatBytes(torrent.total_size);
  if (torrent.left_bytes > 0) {
    return { primary, sub: `${formatBytes(torrent.left_bytes)} left` };
  }
  if (torrent.is_finished || torrent.progress_ppm >= 1_000_000) {
    return { primary, sub: "Complete" };
  }
  return { primary, sub: "—" };
}

export function formatScopeLabel(scope: RbacScope): string {
  switch (scope) {
    case "Admin":
      return "Admin";
    case "StandardRemote":
      return "Standard Remote";
    case "DesktopUi":
      return "Desktop UI";
    case "ArrAutomation":
      return "Arr Automation";
    case "ReadOnly":
      return "Read Only";
    case "StreamOnly":
      return "Stream Only";
  }
}

export function formatDnsPolicyLabel(policy: string): string {
  switch (policy) {
    case "interface_dns_only":
      return "Tunnel only";
    case "bound_doh":
      return "Encrypted (DoH)";
    case "bound_dot":
      return "Encrypted (DoT)";
    case "proxy_remote_only":
      return "Proxy remote";
    default:
      return policy.replace(/_/g, " ");
  }
}

const PLAYABLE_MEDIA_EXTS = new Set([
  "mp4",
  "mkv",
  "webm",
  "mov",
  "avi",
  "mp3",
  "flac",
  "wav",
  "ogg",
  "m4a",
]);

export function isPlayableMediaPath(relPath: string): boolean {
  const clean = relPath.replace(/[\s.]+$/g, "");
  const seg = clean.split(/[/\\]/).pop() ?? "";
  const dot = seg.lastIndexOf(".");
  if (dot <= 0 || dot >= seg.length - 1) return false;
  return PLAYABLE_MEDIA_EXTS.has(seg.slice(dot + 1).toLowerCase());
}

export function formatSpeed(bytesPerSec: number | undefined): string {
  if (!bytesPerSec || !Number.isFinite(bytesPerSec) || bytesPerSec <= 0) return "—";
  return `${formatBytes(bytesPerSec)}/s`;
}

export interface DisplayStateInfo {
  label: string;
  className: string;
  hint?: string;
}

export function resolveDisplayState(torrent: TorrentView): DisplayStateInfo {
  if (torrent.quarantine_reason) {
    return {
      label: "Quarantined",
      className: "state-quarantined",
      hint: `Held in staging: ${torrent.quarantine_reason}. Click to review or release to library.`,
    };
  }
  if (torrent.awaiting_file_selection) {
    return {
      label: "Select files",
      className: "state-select-files",
      hint: "Paused before downloading — click to choose which files to keep.",
    };
  }
  return {
    label: formatUiStateLabel(torrent.ui_state),
    className: `state-${torrent.ui_state}`,
  };
}

export function formatEtaDuration(totalSeconds: number): string {
  if (!Number.isFinite(totalSeconds) || totalSeconds < 0) return "∞";
  const rounded = Math.max(0, Math.round(totalSeconds));
  if (rounded < 60) {
    return `${rounded}s`;
  }
  const mins = Math.floor(rounded / 60);
  const secs = rounded % 60;
  if (mins < 60) {
    return secs === 0 ? `${mins}m` : `${mins}m ${secs}s`;
  }
  const hours = Math.floor(mins / 60);
  const remMins = mins % 60;
  if (hours < 24) {
    return remMins === 0 ? `${hours}h` : `${hours}h ${remMins}m`;
  }
  const days = Math.floor(hours / 24);
  const remHours = hours % 24;
  return remHours === 0 ? `${days}d` : `${days}d ${remHours}h`;
}

export function formatTorrentEta(torrent: TorrentView, observedRateBps?: number): string {
  if (torrent.is_finished || torrent.progress_ppm >= 1_000_000) {
    return "Done";
  }
  if (torrent.paused || torrent.awaiting_file_selection || isMetadataPending(torrent)) {
    return "—";
  }
  if (typeof torrent.eta_secs === "number" && Number.isFinite(torrent.eta_secs) && torrent.eta_secs >= 0) {
    return formatEtaDuration(torrent.eta_secs);
  }
  const rate = torrent.download_rate_bps ?? observedRateBps ?? 0;
  if (rate > 0 && torrent.left_bytes > 0) {
    return formatEtaDuration(Math.ceil(torrent.left_bytes / rate));
  }
  const rawState = torrent.ui_state as string;
  if (rawState === "checking" || rawState === "queued") {
    return "—";
  }
  return "∞";
}

export function formatCountdownSeconds(expiresAtMs: number, nowMs: number = Date.now()): number {
  return Math.max(0, Math.ceil((expiresAtMs - nowMs) / 1000));
}
