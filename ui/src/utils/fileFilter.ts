export type FileCategoryFilter = "all" | "video" | "audio" | "subtitles" | "risky";

const VIDEO_EXTS = new Set<string>([
  "mp4",
  "mkv",
  "avi",
  "mov",
  "wmv",
  "webm",
  "m4v",
  "ts",
  "flv",
  "vob",
  "ogv",
]);

const AUDIO_EXTS = new Set<string>([
  "mp3",
  "flac",
  "wav",
  "aac",
  "ogg",
  "oga",
  "opus",
  "m4a",
]);

const SUBTITLE_EXTS = new Set<string>(["srt", "sub", "ass", "ssa", "vtt", "idx"]);

function extractLowerExtension(relPath: string): string | null {
  const clean = relPath.trim().replace(/[\s.]+$/g, "");
  const seg = clean.split(/[/\\]/).pop() ?? "";
  const dot = seg.lastIndexOf(".");
  if (dot <= 0 || dot >= seg.length - 1) return null;
  return seg.slice(dot + 1).toLowerCase();
}

/**
 * Pure iterative linear-time wildcard glob matcher supporting `*` and `?` (case-insensitive).
 * Zero RegExp allocation prevents ReDoS on untrusted user queries.
 */
export function matchGlobToken(text: string, pattern: string): boolean {
  const s = text.toLowerCase();
  const p = pattern.toLowerCase();
  let si = 0;
  let pi = 0;
  let starPi = -1;
  let matchSi = 0;

  while (si < s.length) {
    if (pi < p.length && (p[pi] === "?" || p[pi] === s[si])) {
      si += 1;
      pi += 1;
    } else if (pi < p.length && p[pi] === "*") {
      starPi = pi;
      matchSi = si;
      pi += 1;
    } else if (starPi !== -1) {
      pi = starPi + 1;
      matchSi += 1;
      si = matchSi;
    } else {
      return false;
    }
  }

  while (pi < p.length && p[pi] === "*") {
    pi += 1;
  }
  return pi === p.length;
}

function matchesSingleToken(relPath: string, basename: string, rawToken: string): boolean {
  const hasWildcard = rawToken.includes("*") || rawToken.includes("?");
  if (hasWildcard) {
    return matchGlobToken(basename, rawToken) || matchGlobToken(relPath, rawToken);
  }
  const needle = rawToken.toLowerCase();
  return relPath.toLowerCase().includes(needle);
}

/**
 * Matches comma/whitespace-separated include and `!exclude` glob/substring tokens against
 * a torrent file's relative path and basename.
 */
export function matchesFileFilter(relPath: string, rawQuery: string): boolean {
  const trimmed = rawQuery.trim();
  if (!trimmed) return true;

  const tokens = trimmed
    .split(/[\s,]+/)
    .map((t) => t.trim())
    .filter(Boolean);
  if (tokens.length === 0) return true;

  const normalizedPath = relPath.replace(/\\/g, "/");
  const basename = normalizedPath.split("/").pop() ?? normalizedPath;

  const includes: string[] = [];
  const excludes: string[] = [];
  for (const tok of tokens) {
    if (tok.startsWith("!") && tok.length > 1) {
      excludes.push(tok.slice(1));
    } else if (!tok.startsWith("!")) {
      includes.push(tok);
    }
  }

  for (const ex of excludes) {
    if (matchesSingleToken(normalizedPath, basename, ex)) {
      return false;
    }
  }

  if (includes.length === 0) {
    return true;
  }
  return includes.some((inc) => matchesSingleToken(normalizedPath, basename, inc));
}

export function matchesFileCategory(
  relPath: string,
  isFlagged: boolean,
  category: FileCategoryFilter,
): boolean {
  if (category === "all") return true;
  if (category === "risky") return isFlagged;
  const ext = extractLowerExtension(relPath);
  if (!ext) return false;
  if (category === "video") return VIDEO_EXTS.has(ext);
  if (category === "audio") return AUDIO_EXTS.has(ext);
  if (category === "subtitles") return SUBTITLE_EXTS.has(ext);
  return true;
}

export interface FileDirectoryGroup<T extends { rel_path: string }> {
  dirKey: string;
  label: string;
  files: T[];
}

/**
 * Groups torrent files by parent directory (`""` = torrent root) preserving sorted directory order.
 */
export function groupFilesByDirectory<T extends { rel_path: string }>(
  files: T[],
): Array<FileDirectoryGroup<T>> {
  const byDir = new Map<string, T[]>();
  for (const file of files) {
    const normalized = file.rel_path.replace(/\\/g, "/");
    const lastSlash = normalized.lastIndexOf("/");
    const dirKey = lastSlash > 0 ? normalized.slice(0, lastSlash) : "";
    const list = byDir.get(dirKey);
    if (list) {
      list.push(file);
    } else {
      byDir.set(dirKey, [file]);
    }
  }
  const entries = [...byDir.entries()].sort(([a], [b]) => {
    if (a === b) return 0;
    if (a === "") return -1;
    if (b === "") return 1;
    return a.localeCompare(b);
  });
  return entries.map(([dirKey, groupFiles]) => ({
    dirKey,
    label: dirKey === "" ? "Root folder" : dirKey,
    files: groupFiles,
  }));
}
