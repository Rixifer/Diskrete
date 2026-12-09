import type { FileEntryView } from "../types/api";

// Executable extension, double-extension spoofing, and Unicode BiDi override/isolate detector.

export const DANGEROUS_EXTENSIONS = new Set<string>([
  "exe",
  "bat",
  "cmd",
  "com",
  "scr",
  "msi",
  "msp",
  "ps1",
  "psm1",
  "psd1",
  "vbs",
  "vbe",
  "js",
  "jse",
  "wsf",
  "wsh",
  "lnk",
  "hta",
  "sh",
  "app",
  "dmg",
  "pkg",
  "apk",
  "jar",
  "iso",
  "img",
  "vhd",
  "vhdx",
  "vmdk",
  "dll",
  "sys",
  "cab",
  "pif",
  "gadget",
  "msc",
  "cpl",
  "reg",
  "inf",
  "scf",
  "url",
  "deb",
  "rpm",
  // Formats that run code (or install software) when opened, without looking like a program.
  "chm",
  "hlp",
  "msu",
  "msix",
  "msixbundle",
  "appx",
  "appxbundle",
  "appinstaller",
  "appref-ms",
  "diagcab",
  "wsc",
  "sct",
  "xll",
  "library-ms",
  "search-ms",
  "searchconnector-ms",
  "settingcontent-ms",
  // Macro-enabled Office formats (the extension itself announces embedded code).
  "docm",
  "dotm",
  "xlsm",
  "xlsb",
  "xltm",
  "xlam",
  "pptm",
  "ppsm",
  "ppam",
  // Self-contained Linux launcher. (Generic words such as "run", "command", or "desktop" are
  // deliberately absent: this list is also applied to dotted torrent titles.)
  "appimage",
]);

const BENIGN_DECOY_EXTENSIONS = new Set<string>([
  "pdf",
  "doc",
  "docx",
  "xls",
  "xlsx",
  "ppt",
  "pptx",
  "txt",
  "rtf",
  "csv",
  "jpg",
  "jpeg",
  "png",
  "gif",
  "webp",
  "mp3",
  "flac",
  "wav",
  "mp4",
  "mkv",
  "avi",
  "mov",
  "zip",
  "rar",
  "7z",
  "nfo",
  "srt",
  "sub",
]);

export interface BidiMarker {
  codePointHex: string;
  label: string;
  index: number;
}

export interface FilenameSafetyReport {
  raw: string;
  safeDisplayName: string;
  hasDangerousExtension: boolean;
  matchedExtension: string | null;
  hasDoubleExtensionSpoof: boolean;
  hasBidiOverride: boolean;
  bidiMarkers: BidiMarker[];
  isFlagged: boolean;
  reasons: string[];
}

export type TorrentContextProfile = "media" | "software" | "mixed";

export interface TorrentSafetySummary {
  profile: TorrentContextProfile;
  highRiskFiles: FilenameSafetyReport[];
  routineSoftwareFiles: FilenameSafetyReport[];
}

const MEDIA_OR_DOC_CONTENT_EXTS = new Set<string>([
  "mp4",
  "mkv",
  "avi",
  "mov",
  "wmv",
  "webm",
  "mp3",
  "flac",
  "wav",
  "aac",
  "ogg",
  "m4a",
  "jpg",
  "jpeg",
  "png",
  "gif",
  "webp",
  "pdf",
  "epub",
  "mobi",
  "srt",
  "sub",
  "ass",
  "nfo",
]);

const ROUTINE_SOFTWARE_INSTALLER_EXTS = new Set<string>([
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
  ".cab",
  ".app",
]);

const PLAYBACK_MEDIA_EXTS = new Set<string>([
  "mp4",
  "mkv",
  "avi",
  "mov",
  "wmv",
  "webm",
  "mp3",
  "flac",
  "wav",
  "aac",
  "ogg",
  "m4a",
]);

function extractLowerExt(pathOrName: string): string | null {
  const clean = pathOrName.replace(/[\s.]+$/g, "");
  const seg = clean.split(/[/\\]/).pop() ?? "";
  const dot = seg.lastIndexOf(".");
  if (dot <= 0 || dot >= seg.length - 1) return null;
  return seg.slice(dot + 1).toLowerCase();
}

export function analyzeTorrentSafety(
  _torrentName: string,
  fileReports: FilenameSafetyReport[],
  allRelPaths: string[] = [],
  allFileSizes: number[] = [],
): TorrentSafetySummary {
  let mediaCount = 0;
  let playbackMediaCount = 0;
  let softwareCount = 0;
  for (const rel of allRelPaths) {
    const ext = extractLowerExt(rel);
    if (!ext) continue;
    if (MEDIA_OR_DOC_CONTENT_EXTS.has(ext)) {
      mediaCount += 1;
      if (["mp4", "mkv", "avi", "mov", "wmv", "webm", "mp3", "flac", "wav", "aac", "ogg", "m4a"].includes(ext)) {
        playbackMediaCount += 1;
      }
    } else if (DANGEROUS_EXTENSIONS.has(ext) || ["bin", "cue", "pak", "vpk"].includes(ext)) {
      softwareCount += 1;
    }
  }

  // Byte-weighted guard: file *counts* and torrent names are attacker-controlled for free
  // (one movie plus `Play.exe` + `codec.dll`, or a few empty `.bin` pads, outnumbers the media).
  // Never downgrade risk classification based on torrent name keywords; classify strictly from
  // observed payload file types and sizes.
  let playbackBytes = 0;
  let totalBytes = 0;
  if (allFileSizes.length === allRelPaths.length) {
    allRelPaths.forEach((rel, idx) => {
      const size = allFileSizes[idx] ?? 0;
      if (!Number.isFinite(size) || size <= 0) return;
      totalBytes += size;
      const ext = extractLowerExt(rel);
      if (ext && PLAYBACK_MEDIA_EXTS.has(ext)) playbackBytes += size;
    });
  }
  const mediaDominatesBytes = totalBytes > 0 && playbackBytes * 2 >= totalBytes;

  let profile: TorrentContextProfile = "mixed";
  if (mediaDominatesBytes) {
    profile = "media";
  } else if (playbackMediaCount > 0 && softwareCount <= playbackMediaCount) {
    profile = "media";
  } else if (mediaCount > 0 && softwareCount <= 1) {
    profile = "media";
  } else if (softwareCount > mediaCount) {
    profile = "software";
  }

  const highRiskFiles: FilenameSafetyReport[] = [];
  const routineSoftwareFiles: FilenameSafetyReport[] = [];

  for (const rep of fileReports) {
    if (!rep.isFlagged) continue;
    const ext = (rep.matchedExtension ?? "").toLowerCase();
    const isRoutineInstallerExt = ROUTINE_SOFTWARE_INSTALLER_EXTS.has(ext);
    const isDeceptiveOrScript =
      rep.hasBidiOverride || rep.hasDoubleExtensionSpoof || !isRoutineInstallerExt;

    if (isDeceptiveOrScript || profile === "media") {
      highRiskFiles.push(rep);
    } else {
      routineSoftwareFiles.push(rep);
    }
  }

  return { profile, highRiskFiles, routineSoftwareFiles };
}

function describeBidiCodePoint(cp: number): string | null {
  if (cp === 0x061c) return "ALM";
  if (cp === 0x200b) return "ZWSP";
  if (cp === 0x200c) return "ZWNJ";
  if (cp === 0x200d) return "ZWJ";
  if (cp === 0x200e) return "LRM";
  if (cp === 0x200f) return "RLM";
  if (cp === 0x202a) return "LRE";
  if (cp === 0x202b) return "RLE";
  if (cp === 0x202c) return "PDF";
  if (cp === 0x202d) return "LRO";
  if (cp === 0x202e) return "RLO";
  if (cp === 0x2060) return "WJ";
  if (cp === 0x2066) return "LRI";
  if (cp === 0x2067) return "RLI";
  if (cp === 0x2068) return "FSI";
  if (cp === 0x2069) return "PDI";
  if (cp === 0xfeff) return "BOM";
  return null;
}

function isBidiControl(cp: number): boolean {
  return (
    cp === 0x061c ||
    (cp >= 0x200b && cp <= 0x200f) ||
    (cp >= 0x202a && cp <= 0x202e) ||
    cp === 0x2060 ||
    (cp >= 0x2066 && cp <= 0x2069) ||
    cp === 0xfeff
  );
}

/**
 * Strips dangerous invisible BiDi control characters and replaces them with visible
 * `[U+XXXX]` markers so filenames cannot visually reverse `.exe` into `.pdf` or `cod.exe`.
 */
export function revealAndEscapeBidi(input: string): {
  safeDisplayName: string;
  bidiMarkers: BidiMarker[];
  strippedForExtensionCheck: string;
} {
  const bidiMarkers: BidiMarker[] = [];
  let safeDisplayName = "";
  let strippedForExtensionCheck = "";

  let index = 0;
  for (const ch of input) {
    const cp = ch.codePointAt(0);
    if (cp !== undefined && isBidiControl(cp)) {
      const hex = `U+${cp.toString(16).toUpperCase().padStart(4, "0")}`;
      const label = describeBidiCodePoint(cp) ?? "BIDI";
      bidiMarkers.push({ codePointHex: hex, label, index });
      safeDisplayName += `[${hex}:${label}]`;
    } else {
      safeDisplayName += ch;
      strippedForExtensionCheck += ch;
    }
    index += 1;
  }

  return { safeDisplayName, bidiMarkers, strippedForExtensionCheck };
}

export function inspectFilenameSafety(rawPathOrName: string): FilenameSafetyReport {
  const { safeDisplayName, bidiMarkers, strippedForExtensionCheck } =
    revealAndEscapeBidi(rawPathOrName);

  // Extract basename across POSIX and Windows separators, stripping trailing dots/spaces.
  const segments = strippedForExtensionCheck.split(/[/\\]/);
  const basenameRaw = segments[segments.length - 1] ?? "";
  const basename = basenameRaw.replace(/[\s.]+$/g, "");

  const parts = basename.split(".").filter((p) => p.length > 0);
  const lastExt = parts.length >= 2 ? (parts[parts.length - 1] ?? "").toLowerCase() : null;
  const prevExt = parts.length >= 3 ? (parts[parts.length - 2] ?? "").toLowerCase() : null;

  const hasDangerousExtension = lastExt !== null && DANGEROUS_EXTENSIONS.has(lastExt);
  const hasDoubleExtensionSpoof =
    hasDangerousExtension &&
    parts.length >= 3 &&
    prevExt !== null &&
    (BENIGN_DECOY_EXTENSIONS.has(prevExt) || prevExt.length <= 5);

  const hasBidiOverride = bidiMarkers.length > 0;
  const reasons: string[] = [];

  if (hasBidiOverride) {
    const codes = bidiMarkers.map((m) => m.codePointHex).join(", ");
    reasons.push(`Contains Unicode BiDi directional control (${codes})`);
  }
  if (hasDoubleExtensionSpoof && prevExt && lastExt) {
    reasons.push(`Double-extension spoofing detected (.${prevExt}.${lastExt})`);
  } else if (hasDangerousExtension && lastExt) {
    reasons.push(`Executable or script extension (.${lastExt})`);
  }

  return {
    raw: rawPathOrName,
    safeDisplayName,
    hasDangerousExtension,
    matchedExtension: hasDangerousExtension ? `.${lastExt}` : null,
    hasDoubleExtensionSpoof,
    hasBidiOverride,
    bidiMarkers,
    isFlagged: hasDangerousExtension || hasDoubleExtensionSpoof || hasBidiOverride,
    reasons,
  };
}

/**
 * Prefers the canonical server-computed Rust safety verdict when available on a file entry,
 * falling back cleanly to client-side filename analysis for mocks or older daemons.
 */
export function resolveFileSafety(file: FileEntryView): FilenameSafetyReport {
  const client = inspectFilenameSafety(file.rel_path);
  const srv = file.safety;
  if (!srv) {
    return client;
  }
  return {
    raw: file.rel_path,
    safeDisplayName: srv.safe_display_name || client.safeDisplayName,
    hasDangerousExtension: srv.has_dangerous_extension,
    matchedExtension: srv.matched_extension ?? null,
    hasDoubleExtensionSpoof: srv.has_double_extension_spoof,
    hasBidiOverride: srv.has_bidi_override,
    bidiMarkers: client.bidiMarkers,
    isFlagged: srv.is_flagged,
    reasons: srv.reasons && srv.reasons.length > 0 ? srv.reasons : client.reasons,
  };
}
