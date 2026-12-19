import "../styles/create-torrent.css";
import React, { useEffect, useId, useMemo, useRef, useState } from "react";
import { revealAndEscapeBidi } from "../security/filenameSafety";
import type { RbacCapabilities } from "../security/rbac";
import type { ControlTransport } from "../transport/ControlTransport";
import type {
  CreateTorrentRequest,
  CreateTorrentResponse,
  TorrentCreateFormat,
} from "../types/api";
import { formatBytes } from "../utils/format";
import { ModalDialog } from "./ModalDialog";

export interface CreateTorrentModalProps {
  open: boolean;
  transport: ControlTransport;
  capabilities: RbacCapabilities;
  approvedSaveRoots: string[];
  onApprovedRootAuthorized?: (root: string) => void;
  onCreatedSeed?: (torrentId: number) => void;
  onNotify?: (message: string, kind?: "info" | "success" | "warn") => void;
  onClose: () => void;
}

const PIECE_SIZE_OPTIONS: Array<{ value: string; label: string }> = [
  { value: "", label: "Auto (16 KiB - 32 MiB)" },
  { value: "16384", label: "16 KiB" },
  { value: "32768", label: "32 KiB" },
  { value: "65536", label: "64 KiB" },
  { value: "131072", label: "128 KiB" },
  { value: "262144", label: "256 KiB" },
  { value: "524288", label: "512 KiB" },
  { value: "1048576", label: "1 MiB" },
  { value: "2097152", label: "2 MiB" },
  { value: "4194304", label: "4 MiB" },
  { value: "8388608", label: "8 MiB" },
  { value: "16777216", label: "16 MiB" },
  { value: "33554432", label: "32 MiB" },
  { value: "67108864", label: "64 MiB" },
];

const PIECE_SIZE_PRESETS: Array<{ value: string; label: string }> = [
  { value: "", label: "Auto" },
  { value: "262144", label: "256 KiB" },
  { value: "524288", label: "512 KiB" },
  { value: "1048576", label: "1 MiB" },
  { value: "2097152", label: "2 MiB" },
  { value: "4194304", label: "4 MiB" },
  { value: "8388608", label: "8 MiB" },
  { value: "16777216", label: "16 MiB" },
];

const FORMAT_OPTIONS: Array<{
  value: TorrentCreateFormat;
  label: string;
  testId: string;
}> = [
  {
    value: "v1",
    label: "v1 (Universal / Private Trackers)",
    testId: "create-format-v1",
  },
  {
    value: "hybrid",
    label: "Hybrid (v1 + v2)",
    testId: "create-format-hybrid",
  },
  {
    value: "v2",
    label: "v2 Only (BEP 52)",
    testId: "create-format-v2",
  },
];

export function parseTrackerTiersInput(raw: string): string[][] {
  const tiers: string[][] = [];
  let current: string[] = [];
  for (const line of raw.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed) {
      if (current.length > 0) {
        tiers.push(current);
        current = [];
      }
      continue;
    }
    current.push(trimmed);
  }
  if (current.length > 0) {
    tiers.push(current);
  }
  return tiers;
}

export function parseCommaOrLineList(raw: string): string[] {
  return raw
    .split(/[\r\n,]+/)
    .map((s) => s.trim())
    .filter((s) => s.length > 0);
}

function triggerTorrentDownload(torrentBase64: string, name: string): void {
  const binary = atob(torrentBase64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    bytes[i] = binary.charCodeAt(i);
  }
  const blob = new Blob([bytes], { type: "application/x-bittorrent" });
  const url = URL.createObjectURL(blob);
  const safeBase = name.trim().replace(/[\\/:*?"<>|]/g, "_") || "release";
  const a = document.createElement("a");
  a.href = url;
  a.download = safeBase.endsWith(".torrent") ? safeBase : `${safeBase}.torrent`;
  document.body.appendChild(a);
  a.click();
  a.remove();
  window.setTimeout(() => {
    URL.revokeObjectURL(url);
  }, 1_000);
}

export const CreateTorrentModal: React.FC<CreateTorrentModalProps> = ({
  open,
  transport,
  capabilities,
  approvedSaveRoots,
  onApprovedRootAuthorized,
  onCreatedSeed,
  onNotify,
  onClose,
}) => {
  const titleId = useId();
  const sourcePathId = useId();
  const sourceHelpId = useId();
  const sourceErrorId = useId();
  const pieceSizeId = useId();
  const sourceTagId = useId();
  const nameOverrideId = useId();
  const trackersId = useId();
  const webSeedsId = useId();
  const commentId = useId();
  const excludeGlobsId = useId();
  const categoryId = useId();

  const sourceInputRef = useRef<HTMLInputElement | null>(null);
  const resultCardRef = useRef<HTMLDivElement | null>(null);

  const [sourcePath, setSourcePath] = useState("");
  const [sourceTouched, setSourceTouched] = useState(false);
  const [sourceError, setSourceError] = useState<string | null>(null);
  const [format, setFormat] = useState<TorrentCreateFormat>("v1");
  const [pieceSizeStr, setPieceSizeStr] = useState("");
  const [isPrivate, setIsPrivate] = useState(false);
  const [sourceTag, setSourceTag] = useState("");
  const [nameOverride, setNameOverride] = useState("");
  const [trackersText, setTrackersText] = useState("");
  const [webSeedsText, setWebSeedsText] = useState("");
  const [comment, setComment] = useState("");
  const [excludeGlobsText, setExcludeGlobsText] = useState("");
  const [useDefaultExcludes, setUseDefaultExcludes] = useState(true);
  const [deterministic, setDeterministic] = useState(false);
  const [startSeeding, setStartSeeding] = useState(false);
  const [paused, setPaused] = useState(false);
  const [category, setCategory] = useState("");

  const [busy, setBusy] = useState(false);
  const [elapsedTenths, setElapsedTenths] = useState(0);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [result, setResult] = useState<CreateTorrentResponse | null>(null);
  const sessionRef = useRef(0);
  const mountedRef = useRef(true);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      sessionRef.current += 1;
    };
  }, []);

  useEffect(() => {
    sessionRef.current += 1;
    setBusy(false);
    if (!open) {
      setSourcePath("");
      setSourceTouched(false);
      setSourceError(null);
      setFormat("v1");
      setPieceSizeStr("");
      setIsPrivate(false);
      setSourceTag("");
      setNameOverride("");
      setTrackersText("");
      setWebSeedsText("");
      setComment("");
      setExcludeGlobsText("");
      setUseDefaultExcludes(true);
      setDeterministic(false);
      setStartSeeding(false);
      setPaused(false);
      setCategory("");
      setElapsedTenths(0);
      setErrorMsg(null);
      setResult(null);
      return;
    }
    setErrorMsg(null);
    setSourceError(null);
    setSourceTouched(false);
  }, [open]);

  useEffect(() => {
    if (!busy) {
      return;
    }
    setElapsedTenths(0);
    const timer = window.setInterval(() => {
      setElapsedTenths((prev) => prev + 1);
    }, 100);
    return () => {
      window.clearInterval(timer);
    };
  }, [busy]);

  useEffect(() => {
    if (result && !busy) {
      resultCardRef.current?.scrollIntoView?.({ block: "nearest" });
    }
  }, [result, busy]);

  const parsedTrackerTiers = useMemo(() => parseTrackerTiersInput(trackersText), [trackersText]);
  const trackerUrlCount = useMemo(
    () => parsedTrackerTiers.reduce((acc, tier) => acc + tier.length, 0),
    [parsedTrackerTiers],
  );
  const webSeedCount = useMemo(() => parseCommaOrLineList(webSeedsText).length, [webSeedsText]);
  const activePieceLabel = useMemo(() => {
    const presetMatch = PIECE_SIZE_PRESETS.find((opt) => opt.value === pieceSizeStr);
    if (presetMatch) return presetMatch.label;
    const optionMatch = PIECE_SIZE_OPTIONS.find((opt) => opt.value === pieceSizeStr);
    return optionMatch ? optionMatch.label : "Auto";
  }, [pieceSizeStr]);

  const handleBrowseFolder = async () => {
    if (!transport.pickDirectory) return;
    try {
      const picked = await transport.pickDirectory();
      if (picked) {
        setSourcePath(picked);
        setSourceError(null);
        setSourceTouched(true);
        onApprovedRootAuthorized?.(picked);
      }
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    }
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setErrorMsg(null);

    if (!capabilities.canCreateTorrent || !transport.createTorrent) {
      setErrorMsg("This session scope does not permit torrent creation.");
      return;
    }

    const trimmedSource = sourcePath.trim();
    if (!trimmedSource) {
      setSourceError("Please enter or choose a source file or folder path.");
      sourceInputRef.current?.focus();
      return;
    }

    const parsedPieceLen = pieceSizeStr ? Number.parseInt(pieceSizeStr, 10) : undefined;
    const trimmedSourceTag = sourceTag.trim();
    const trimmedName = nameOverride.trim();
    const trimmedComment = comment.trim();
    const trimmedCategory = category.trim();

    const req: CreateTorrentRequest = {
      source_path: trimmedSource,
      format,
      ...(parsedPieceLen && Number.isFinite(parsedPieceLen)
        ? { piece_length: parsedPieceLen }
        : {}),
      is_private: isPrivate,
      ...(trimmedSourceTag ? { source: trimmedSourceTag } : {}),
      ...(trimmedName ? { name: trimmedName } : {}),
      tracker_tiers: parsedTrackerTiers,
      web_seeds: parseCommaOrLineList(webSeedsText),
      ...(trimmedComment ? { comment: trimmedComment } : {}),
      deterministic,
      use_default_excludes: useDefaultExcludes,
      exclude_globs: parseCommaOrLineList(excludeGlobsText),
      start_seeding: startSeeding,
      paused: startSeeding && paused,
      ...(startSeeding && trimmedCategory ? { category: trimmedCategory } : {}),
    };

    const sessionId = sessionRef.current;
    setBusy(true);
    try {
      const created = await transport.createTorrent(req);
      if (!mountedRef.current || sessionRef.current !== sessionId) return;
      setResult(created);
      onNotify?.(
        created.seeded_torrent_id != null
          ? `Created '${created.name}' and started seeding (ID #${created.seeded_torrent_id})`
          : `Created '${created.name}' (.torrent ready)`,
        "success",
      );
      if (created.seeded_torrent_id != null) {
        onCreatedSeed?.(created.seeded_torrent_id);
      }
      resultCardRef.current?.scrollIntoView?.({ block: "nearest", behavior: "smooth" });
    } catch (err) {
      if (!mountedRef.current || sessionRef.current !== sessionId) return;
      setErrorMsg(err instanceof Error ? err.message : String(err));
    } finally {
      if (mountedRef.current && sessionRef.current === sessionId) {
        setBusy(false);
      }
    }
  };

  const handleCopyMagnet = async () => {
    if (!result?.magnet_uri) return;
    try {
      await navigator.clipboard?.writeText(result.magnet_uri);
      onNotify?.("Magnet link copied to clipboard", "success");
    } catch {
      setErrorMsg("Clipboard write was denied by browser permissions.");
    }
  };

  const describedByIds = [sourceHelpId, sourceError ? sourceErrorId : ""]
    .filter(Boolean)
    .join(" ");

  const safeResultName = result ? revealAndEscapeBidi(result.name).safeDisplayName : "";

  return (
    <ModalDialog
      open={open}
      labelledBy={titleId}
      onClose={onClose}
      cardClassName="modal-card modal-wide create-torrent-dialog"
      cardTestId="create-torrent-modal"
    >
      <div className="modal-header create-modal-header">
        <div>
          <span className="create-eyebrow">Torrent Builder</span>
          <h2 id={titleId}>Create Torrent</h2>
          <p className="muted-text">
            Build deterministic v1, v2 (BEP 52), or hybrid .torrent files cleanly without
            system junk or symlink escapes.
          </p>
        </div>
        <button type="button" className="modal-close-btn" onClick={onClose} aria-label="Close">
          ×
        </button>
      </div>

      <form
        className="create-modal-form"
        onSubmit={(e) => void handleSubmit(e)}
        noValidate
        aria-labelledby={titleId}
      >
        <div className="modal-body create-modal-body">
          {/* 1. Source Payload & Format */}
          <section className="create-well" aria-label="Source Payload and Format">
            <div className="create-well-head">
              <h3 className="create-well-title">Source Payload</h3>
              <span className="create-well-meta">
                {capabilities.canUseCustomSavePath ? "Any folder path" : "Approved folders"}
              </span>
            </div>

            <div className="field-label">
              <label htmlFor={sourcePathId}>
                Source File or Folder Path <span className="create-required-mark">*</span>
              </label>
              <div className="create-path-row">
                <input
                  ref={sourceInputRef}
                  id={sourcePathId}
                  name="source_path"
                  type="text"
                  className="create-mono-input"
                  value={sourcePath}
                  required
                  autoCorrect="off"
                  autoCapitalize="none"
                  spellCheck={false}
                  aria-invalid={sourceError ? "true" : undefined}
                  aria-describedby={describedByIds}
                  data-testid="create-source-path-input"
                  placeholder={approvedSaveRoots[0] ?? "/downloads/my-release"}
                  onChange={(e) => {
                    setSourcePath(e.target.value);
                    if (sourceError) setSourceError(null);
                  }}
                  onBlur={() => {
                    if (sourceTouched && !sourcePath.trim()) {
                      setSourceError("Please enter or choose a source file or folder path.");
                    }
                    setSourceTouched(true);
                  }}
                />
                {transport.pickDirectory && (
                  <button
                    type="button"
                    className="btn-compact create-browse-btn"
                    onClick={() => void handleBrowseFolder()}
                    data-testid="create-browse-dir-btn"
                  >
                    Browse Folder...
                  </button>
                )}
              </div>
              <span id={sourceHelpId} className="create-helper-text">
                {capabilities.canUseCustomSavePath
                  ? "Regular files and directories only; OS symlinks are skipped automatically."
                  : transport.pickDirectory
                    ? `Choose a folder inside your approved download folders, or use Browse Folder... to approve a folder on this PC${
                        approvedSaveRoots.length > 0 ? `: ${approvedSaveRoots.join(", ")}` : "."
                      }`
                    : `Must be inside an approved download folder${
                        approvedSaveRoots.length > 0 ? `: ${approvedSaveRoots.join(", ")}` : "."
                      }`}
              </span>
              {sourceError && (
                <div id={sourceErrorId} role="alert" className="error-banner">
                  {sourceError}
                </div>
              )}
            </div>

            <fieldset className="create-format-fieldset">
              <legend>Format</legend>
              <div className="create-format-radios">
                {FORMAT_OPTIONS.map((opt) => {
                  const selected = format === opt.value;
                  return (
                    <label
                      key={opt.value}
                      className={`create-format-option${selected ? " is-selected" : ""}`}
                    >
                      <input
                        type="radio"
                        name="format"
                        value={opt.value}
                        checked={selected}
                        onChange={() => setFormat(opt.value)}
                        data-testid={opt.testId}
                      />
                      <span className="create-format-dot" aria-hidden="true" />
                      <span>{opt.label}</span>
                    </label>
                  );
                })}
              </div>
            </fieldset>
          </section>

          {/* 2. Piece Geometry & Privacy Flags */}
          <section className="create-well" aria-label="Piece Size and Privacy Options">
            <div className="create-well-head">
              <h3 className="create-well-title">Piece Geometry & Integrity</h3>
              <span className="create-well-meta tabular-nums">{activePieceLabel}</span>
            </div>

            <div className="create-piece-header">
              <label htmlFor={pieceSizeId}>Piece Size</label>
              <div className="create-piece-select-wrap">
                <select
                  id={pieceSizeId}
                  name="piece_length"
                  value={pieceSizeStr}
                  onChange={(e) => setPieceSizeStr(e.target.value)}
                  data-testid="create-piece-size-select"
                >
                  {PIECE_SIZE_OPTIONS.map((opt) => (
                    <option key={opt.value || "auto"} value={opt.value}>
                      {opt.label}
                    </option>
                  ))}
                </select>
              </div>
            </div>

            <div className="create-piece-presets" role="group" aria-label="Piece size quick presets">
              {PIECE_SIZE_PRESETS.map((preset) => {
                const isActive = pieceSizeStr === preset.value;
                return (
                  <button
                    key={preset.value || "auto"}
                    type="button"
                    className={`create-piece-preset-btn tabular-nums${isActive ? " is-active" : ""}`}
                    aria-pressed={isActive}
                    onClick={() => setPieceSizeStr(preset.value)}
                  >
                    {preset.label}
                  </button>
                );
              })}
            </div>

            <div className="create-check-list">
              <div className={`create-check-row${isPrivate ? " is-checked" : ""}`}>
                <label className="inline-check">
                  <input
                    type="checkbox"
                    name="is_private"
                    checked={isPrivate}
                    onChange={(e) => setIsPrivate(e.target.checked)}
                    data-testid="create-private-checkbox"
                  />
                  <span>Private torrent (private=1, disable DHT/PEX/magnet export)</span>
                </label>
                <span className="create-check-tag">{isPrivate ? "private=1" : "public"}</span>
              </div>

              <div className={`create-check-row${useDefaultExcludes ? " is-checked" : ""}`}>
                <label className="inline-check">
                  <input
                    type="checkbox"
                    name="use_default_excludes"
                    checked={useDefaultExcludes}
                    onChange={(e) => setUseDefaultExcludes(e.target.checked)}
                    data-testid="create-default-excludes-checkbox"
                  />
                  <span>Exclude OS junk (.DS_Store, Thumbs.db, *.part, *.tmp)</span>
                </label>
                <span className="create-check-tag">{useDefaultExcludes ? "filtered" : "raw"}</span>
              </div>

              <div className={`create-check-row${deterministic ? " is-checked" : ""}`}>
                <label className="inline-check">
                  <input
                    type="checkbox"
                    name="deterministic"
                    checked={deterministic}
                    onChange={(e) => setDeterministic(e.target.checked)}
                    data-testid="create-deterministic-checkbox"
                  />
                  <span>Deterministic output (omit timestamp and client tag)</span>
                </label>
                <span className="create-check-tag">
                  {deterministic ? "reproducible" : "standard"}
                </span>
              </div>
            </div>

            {isPrivate && format !== "v1" && (
              <div role="status" className="warn-banner" data-testid="create-private-v2-warn">
                Most private trackers require pure <strong>v1</strong>; confirm your tracker accepts
                BEP 52 before uploading a {format} torrent.
              </div>
            )}
          </section>

          {/* 3. Trackers, Web Seeds & Release Metadata */}
          <section className="create-well" aria-label="Trackers and Metadata">
            <div className="create-well-head">
              <h3 className="create-well-title">Trackers & Metadata</h3>
              <span className="create-well-meta tabular-nums">
                {parsedTrackerTiers.length} tier{parsedTrackerTiers.length === 1 ? "" : "s"} ·{" "}
                {trackerUrlCount} tracker{trackerUrlCount === 1 ? "" : "s"}
                {webSeedCount > 0
                  ? ` · ${webSeedCount} web seed${webSeedCount === 1 ? "" : "s"}`
                  : ""}
              </span>
            </div>

            <div className="field-label">
              <label htmlFor={trackersId}>
                Trackers (one URL per line; blank line starts new tier)
              </label>
              <textarea
                id={trackersId}
                name="tracker_tiers"
                rows={3}
                className="create-mono-input"
                value={trackersText}
                onChange={(e) => setTrackersText(e.target.value)}
                autoCorrect="off"
                autoCapitalize="none"
                spellCheck={false}
                placeholder="One tracker URL per line"
                data-testid="create-trackers-textarea"
              />
            </div>

            <div className="create-grid-two">
              <div className="field-label">
                <label htmlFor={sourceTagId}>Source Tag (optional)</label>
                <input
                  id={sourceTagId}
                  name="source"
                  type="text"
                  value={sourceTag}
                  onChange={(e) => setSourceTag(e.target.value)}
                  autoCorrect="off"
                  autoCapitalize="none"
                  spellCheck={false}
                  placeholder="e.g. OPS or RED"
                  data-testid="create-source-tag-input"
                />
              </div>

              <div className="field-label">
                <label htmlFor={nameOverrideId}>Torrent Name Override (optional)</label>
                <input
                  id={nameOverrideId}
                  name="name"
                  type="text"
                  value={nameOverride}
                  onChange={(e) => setNameOverride(e.target.value)}
                  autoCorrect="off"
                  autoCapitalize="none"
                  spellCheck={false}
                  placeholder="Uses source basename by default"
                  data-testid="create-name-override-input"
                />
              </div>
            </div>

            <div className="create-grid-two">
              <div className="field-label">
                <label htmlFor={webSeedsId}>Web Seeds (optional URLs)</label>
                <input
                  id={webSeedsId}
                  name="web_seeds"
                  type="text"
                  className="create-mono-input"
                  value={webSeedsText}
                  onChange={(e) => setWebSeedsText(e.target.value)}
                  autoCorrect="off"
                  autoCapitalize="none"
                  spellCheck={false}
                  placeholder="Comma or newline separated HTTPS URLs"
                  data-testid="create-web-seeds-input"
                />
              </div>

              <div className="field-label">
                <label htmlFor={excludeGlobsId}>
                  Extra Exclude Globs (comma or newline separated)
                </label>
                <input
                  id={excludeGlobsId}
                  name="exclude_globs"
                  type="text"
                  className="create-mono-input"
                  value={excludeGlobsText}
                  onChange={(e) => setExcludeGlobsText(e.target.value)}
                  autoCorrect="off"
                  autoCapitalize="none"
                  spellCheck={false}
                  placeholder="*.nfo, *.log"
                  data-testid="create-exclude-globs-input"
                />
              </div>
            </div>

            <div className="field-label">
              <label htmlFor={commentId}>Comment (optional)</label>
              <input
                id={commentId}
                name="comment"
                type="text"
                value={comment}
                onChange={(e) => setComment(e.target.value)}
                placeholder="Release notes or verification reference"
                data-testid="create-comment-input"
              />
            </div>
          </section>

          {/* 4. Post-Creation Seeding Handoff */}
          <section className="create-well" aria-label="Seeding Options">
            <div className="create-well-head">
              <h3 className="create-well-title">Seeding Handoff</h3>
              <span className="create-well-meta">
                {startSeeding ? (paused ? "Add paused" : "Auto-seed active") : "Export file only"}
              </span>
            </div>

            <div className={`create-check-row${startSeeding ? " is-checked" : ""}`}>
              <label className="inline-check">
                <input
                  type="checkbox"
                  name="start_seeding"
                  checked={startSeeding}
                  onChange={(e) => setStartSeeding(e.target.checked)}
                  data-testid="create-start-seeding-checkbox"
                />
                <span>Start seeding immediately in Diskrete</span>
              </label>
              <span className="create-check-tag">{startSeeding ? "seed" : "export"}</span>
            </div>

            {startSeeding && (
              <div className="create-seed-subrow">
                <label className="inline-check">
                  <input
                    type="checkbox"
                    name="paused"
                    checked={paused}
                    onChange={(e) => setPaused(e.target.checked)}
                    data-testid="create-paused-checkbox"
                  />
                  <span>Add paused</span>
                </label>
                <label className="inline-check" htmlFor={categoryId}>
                  <span>Category</span>
                  <input
                    id={categoryId}
                    name="category"
                    type="text"
                    className="create-seed-category-input"
                    value={category}
                    onChange={(e) => setCategory(e.target.value)}
                    placeholder="optional"
                    data-testid="create-category-input"
                  />
                </label>
              </div>
            )}
          </section>

          {/* 5. Error & Piece-Hashing Progress / Result */}
          {errorMsg && (
            <div role="alert" className="error-banner" data-testid="create-error-banner">
              {errorMsg}
            </div>
          )}

          {busy && (
            <div
              className="create-hashing-card"
              role="status"
              aria-live="polite"
              data-testid="create-hashing-progress"
            >
              <div className="create-hashing-head">
                <span className="create-hashing-title">Hashing pieces deterministically...</span>
                <span className="create-hashing-metrics tabular-nums">
                  <span>{(elapsedTenths / 10).toFixed(1)}s</span>
                </span>
              </div>
              <div
                className="create-progress-track"
                role="progressbar"
                aria-label="Piece hashing in progress"
              >
                <div className="create-progress-fill is-active" />
              </div>
              <div className="create-hashing-sub tabular-nums">
                <span>
                  {format.toUpperCase()} · {activePieceLabel}
                </span>
                <span>Computing piece digests</span>
              </div>
            </div>
          )}

          {result && !busy && (
            <div
              ref={resultCardRef}
              className="create-result-card"
              aria-live="polite"
              data-testid="create-result-card"
            >
              <div className="create-hashing-head">
                <span className="create-hashing-title">Piece Hashing Complete</span>
                <span className="create-hashing-metrics tabular-nums">
                  <span>100.0%</span>
                  <span>
                    {result.piece_count} / {result.piece_count} piece
                    {result.piece_count === 1 ? "" : "s"}
                  </span>
                </span>
              </div>
              <div
                className="create-progress-track"
                role="progressbar"
                aria-valuenow={100}
                aria-valuemin={0}
                aria-valuemax={100}
                aria-label="Piece hashing complete"
              >
                <div className="create-progress-fill is-complete" />
              </div>

              <div className="create-result-head">
                <strong>{safeResultName}</strong>
                <span className="create-result-stats tabular-nums">
                  {result.format.toUpperCase()} · {formatBytes(result.total_size)} ·{" "}
                  {result.file_count} file{result.file_count === 1 ? "" : "s"} ·{" "}
                  {result.piece_count} pieces ({formatBytes(result.piece_length)})
                </span>
              </div>

              {(result.info_hash_v1 || result.info_hash_v2) && (
                <div className="create-hash-well">
                  {result.info_hash_v1 && (
                    <div className="create-hash-line">
                      <span>v1</span>
                      <code>{result.info_hash_v1}</code>
                    </div>
                  )}
                  {result.info_hash_v2 && (
                    <div className="create-hash-line">
                      <span>v2</span>
                      <code>{result.info_hash_v2}</code>
                    </div>
                  )}
                </div>
              )}

              {(result.excluded_count > 0 || result.skipped_symlinks > 0) && (
                <div className="create-helper-text tabular-nums" data-testid="create-excluded-summary">
                  {result.excluded_count > 0
                    ? `Excluded ${result.excluded_count} matching junk file(s)`
                    : ""}
                  {result.excluded_count > 0 && result.skipped_symlinks > 0 ? ", " : ""}
                  {result.skipped_symlinks > 0
                    ? `${result.excluded_count > 0 ? "skipped" : "Skipped"} ${result.skipped_symlinks} symlink(s)`
                    : ""}
                  .
                </div>
              )}

              {result.warnings.map((w) => (
                <div key={w} className="warn-banner">
                  {revealAndEscapeBidi(w).safeDisplayName}
                </div>
              ))}

              <div className="create-result-actions">
                <button
                  type="button"
                  className="btn-primary btn-compact"
                  onClick={() => triggerTorrentDownload(result.torrent_base64, result.name)}
                  data-testid="create-download-torrent-btn"
                >
                  Download .torrent
                </button>
                {result.magnet_uri && (
                  <button
                    type="button"
                    className="btn-compact"
                    onClick={() => void handleCopyMagnet()}
                    data-testid="create-copy-magnet-btn"
                  >
                    Copy Magnet
                  </button>
                )}
                {result.seeded_torrent_id != null && (
                  <span className="telemetry-pill tabular-nums" data-testid="create-seeded-badge">
                    Seeding ID #{result.seeded_torrent_id}
                  </span>
                )}
              </div>
            </div>
          )}
        </div>

        <div className="modal-footer create-modal-footer">
          <div className="create-footer-summary tabular-nums">
            {format.toUpperCase()} · {activePieceLabel} · {isPrivate ? "Private" : "Public"}
            {trackerUrlCount > 0
              ? ` · ${trackerUrlCount} tracker${trackerUrlCount === 1 ? "" : "s"}`
              : ""}
          </div>
          <div className="create-footer-actions">
            <button type="button" className="btn-compact" onClick={onClose}>
              Close
            </button>
            <button
              type="submit"
              className="btn-primary"
              disabled={busy}
              data-testid="submit-create-torrent-btn"
            >
              {busy ? "Creating..." : "Create Torrent"}
            </button>
          </div>
        </div>
      </form>
    </ModalDialog>
  );
};
