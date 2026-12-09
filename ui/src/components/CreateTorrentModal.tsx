import React, { useEffect, useId, useRef, useState } from "react";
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
  URL.revokeObjectURL(url);
}

export const CreateTorrentModal: React.FC<CreateTorrentModalProps> = ({
  open,
  transport,
  capabilities,
  approvedSaveRoots,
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
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [result, setResult] = useState<CreateTorrentResponse | null>(null);

  useEffect(() => {
    if (open) {
      setErrorMsg(null);
      setSourceError(null);
      setSourceTouched(false);
    }
  }, [open]);

  const handleBrowseFolder = async () => {
    if (!transport.pickDirectory) return;
    try {
      const picked = await transport.pickDirectory();
      if (picked) {
        setSourcePath(picked);
        setSourceError(null);
        setSourceTouched(true);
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
      tracker_tiers: parseTrackerTiersInput(trackersText),
      web_seeds: parseCommaOrLineList(webSeedsText),
      ...(trimmedComment ? { comment: trimmedComment } : {}),
      deterministic,
      use_default_excludes: useDefaultExcludes,
      exclude_globs: parseCommaOrLineList(excludeGlobsText),
      start_seeding: startSeeding,
      paused: startSeeding && paused,
      ...(startSeeding && trimmedCategory ? { category: trimmedCategory } : {}),
    };

    setBusy(true);
    try {
      const created = await transport.createTorrent(req);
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
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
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

  return (
    <ModalDialog
      open={open}
      labelledBy={titleId}
      onClose={onClose}
      cardClassName="modal-card modal-wide"
      cardTestId="create-torrent-modal"
    >
      <div className="modal-header">
        <div>
          <h2 id={titleId}>Create Torrent</h2>
          <p className="muted-text">
            Build deterministic v1, v2 (BEP 52), or hybrid .torrent files cleanly without
            system junk or symlink escapes.
          </p>
        </div>
        <button type="button" className="btn-ghost" onClick={onClose} aria-label="Close">
          ×
        </button>
      </div>

      <form
        className="modal-body"
        onSubmit={(e) => void handleSubmit(e)}
        noValidate
        aria-labelledby={titleId}
      >
        <div className="field-label">
          <label htmlFor={sourcePathId}>Source File or Folder Path *</label>
          <div className="create-path-row">
            <input
              ref={sourceInputRef}
              id={sourcePathId}
              name="source_path"
              type="text"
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
                className="btn-compact"
                onClick={() => void handleBrowseFolder()}
                data-testid="create-browse-dir-btn"
              >
                Browse Folder...
              </button>
            )}
          </div>
          <span id={sourceHelpId} className="muted-text">
            {capabilities.canUseCustomSavePath
              ? "Regular files and directories only; OS symlinks are skipped automatically."
              : `Confined to approved folders${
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
            <label className="inline-check">
              <input
                type="radio"
                name="format"
                value="v1"
                checked={format === "v1"}
                onChange={() => setFormat("v1")}
                data-testid="create-format-v1"
              />
              <span>v1 (Universal / Private Trackers)</span>
            </label>
            <label className="inline-check">
              <input
                type="radio"
                name="format"
                value="hybrid"
                checked={format === "hybrid"}
                onChange={() => setFormat("hybrid")}
                data-testid="create-format-hybrid"
              />
              <span>Hybrid (v1 + v2)</span>
            </label>
            <label className="inline-check">
              <input
                type="radio"
                name="format"
                value="v2"
                checked={format === "v2"}
                onChange={() => setFormat("v2")}
                data-testid="create-format-v2"
              />
              <span>v2 Only (BEP 52)</span>
            </label>
          </div>
        </fieldset>

        <div className="create-grid-two">
          <div className="field-label">
            <label htmlFor={pieceSizeId}>Piece Size</label>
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
        </div>

        <div className="toggle-pair">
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
        </div>

        {isPrivate && format !== "v1" && (
          <div role="status" className="warn-banner" data-testid="create-private-v2-warn">
            Most private trackers require pure <strong>v1</strong>; confirm your tracker accepts
            BEP 52 before uploading a {format} torrent.
          </div>
        )}

        <div className="field-label">
          <label htmlFor={trackersId}>Trackers (one URL per line; blank line starts new tier)</label>
          <textarea
            id={trackersId}
            name="tracker_tiers"
            rows={3}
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
              data-testid="create-name-override-input"
            />
          </div>

          <div className="field-label">
            <label htmlFor={excludeGlobsId}>Extra Exclude Globs (comma or newline separated)</label>
            <input
              id={excludeGlobsId}
              name="exclude_globs"
              type="text"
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

        <div className="create-grid-two">
          <div className="field-label">
            <label htmlFor={webSeedsId}>Web Seeds (optional URLs)</label>
            <input
              id={webSeedsId}
              name="web_seeds"
              type="text"
              value={webSeedsText}
              onChange={(e) => setWebSeedsText(e.target.value)}
              autoCorrect="off"
              autoCapitalize="none"
              spellCheck={false}
              data-testid="create-web-seeds-input"
            />
          </div>

          <div className="field-label">
            <label htmlFor={commentId}>Comment (optional)</label>
            <input
              id={commentId}
              name="comment"
              type="text"
              value={comment}
              onChange={(e) => setComment(e.target.value)}
              data-testid="create-comment-input"
            />
          </div>
        </div>

        <div className="toggle-pair">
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
          {startSeeding && (
            <>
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
                  value={category}
                  onChange={(e) => setCategory(e.target.value)}
                  placeholder="optional"
                  data-testid="create-category-input"
                />
              </label>
            </>
          )}
        </div>

        {errorMsg && (
          <div role="alert" className="error-banner" data-testid="create-error-banner">
            {errorMsg}
          </div>
        )}

        {result && (
          <div className="create-result-card" aria-live="polite" data-testid="create-result-card">
            <div className="create-result-head">
              <strong>{result.name}</strong>
              <span className="muted-text">
                {result.format.toUpperCase()} • {formatBytes(result.total_size)} •{" "}
                {result.file_count} file{result.file_count === 1 ? "" : "s"} •{" "}
                {result.piece_count} pieces ({formatBytes(result.piece_length)})
              </span>
            </div>
            {result.info_hash_v1 && (
              <div className="create-hash-line">
                <span>v1:</span> <code>{result.info_hash_v1}</code>
              </div>
            )}
            {result.info_hash_v2 && (
              <div className="create-hash-line">
                <span>v2:</span> <code>{result.info_hash_v2}</code>
              </div>
            )}
            {result.excluded_count > 0 && (
              <div className="muted-text">
                Excluded {result.excluded_count} matching junk file(s)
                {result.skipped_symlinks > 0
                  ? `, skipped ${result.skipped_symlinks} symlink(s)`
                  : ""}
                .
              </div>
            )}
            {result.warnings.map((w) => (
              <div key={w} className="warn-banner">
                {w}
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
                <span className="telemetry-pill" data-testid="create-seeded-badge">
                  Seeding ID #{result.seeded_torrent_id}
                </span>
              )}
            </div>
          </div>
        )}

        <div className="modal-footer">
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
      </form>
    </ModalDialog>
  );
};
