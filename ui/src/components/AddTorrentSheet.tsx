import React, { useEffect, useId, useMemo, useRef, useState } from "react";
import { revealAndEscapeBidi } from "../security/filenameSafety";
import type { RbacCapabilities } from "../security/rbac";
import { isSafeMagnetUri } from "../security/urlSafety";
import type { ControlTransport } from "../transport/ControlTransport";
import type { AddTorrentRequest } from "../types/api";
import { formatBytes } from "../utils/format";
import { ModalDialog } from "./ModalDialog";
import "../styles/add-torrent.css";

export interface AddTorrentSheetProps {
  open: boolean;
  transport: ControlTransport;
  capabilities: RbacCapabilities;
  approvedSaveRoots: string[];
  defaultSavePath?: string;
  onApprovedRootAuthorized?: (root: string) => void;
  initialSearchQuery?: string;
  onAdded: (torrentId: number) => void;
  onClose: () => void;
}

export function extractMagnetFromSearch(search: string): string | null {
  const params = new URLSearchParams(search);
  for (const raw of [params.get("magnet"), params.get("url"), params.get("text")]) {
    const trimmed = (raw ?? "").trim();
    if (!trimmed) continue;
    if (isSafeMagnetUri(trimmed)) {
      return trimmed;
    }
    const match = trimmed.match(/magnet:\?[^\s]+/i);
    if (match && isSafeMagnetUri(match[0])) {
      return match[0];
    }
  }
  return null;
}

interface ParsedMagnetPreview {
  displayName: string | null;
  infoHash: string | null;
  trackerCount: number;
}

function parseMagnetPreview(raw: string): ParsedMagnetPreview | null {
  const trimmed = raw.trim();
  if (!isSafeMagnetUri(trimmed)) return null;
  const queryIdx = trimmed.indexOf("?");
  if (queryIdx < 0) return null;
  const params = new URLSearchParams(trimmed.slice(queryIdx + 1));

  const rawDn = params.get("dn")?.trim() ?? "";
  const displayName = rawDn ? revealAndEscapeBidi(rawDn).safeDisplayName : null;

  let infoHash: string | null = null;
  for (const xt of params.getAll("xt")) {
    const btih = xt.match(/^urn:btih:([a-z0-9]{32,40})$/i);
    if (btih?.[1]) {
      infoHash = btih[1].toLowerCase();
      break;
    }
    const btmh = xt.match(/^urn:btmh:([a-z0-9]+)$/i);
    if (btmh?.[1]) {
      infoHash = btmh[1].toLowerCase();
      break;
    }
  }

  const trackerCount = params.getAll("tr").filter((tr) => tr.trim().length > 0).length;
  return { displayName, infoHash, trackerCount };
}

function formatShortHash(hash: string): string {
  if (hash.length <= 16) return hash;
  return `${hash.slice(0, 8)}...${hash.slice(-6)}`;
}

async function readFileAsBytes(file: File): Promise<Uint8Array> {
  if (typeof file.arrayBuffer === "function") {
    const buf = await file.arrayBuffer();
    return new Uint8Array(buf);
  }
  return new Promise<Uint8Array>((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => {
      if (reader.result instanceof ArrayBuffer) {
        resolve(new Uint8Array(reader.result));
      } else {
        reject(new Error("Unexpected FileReader result"));
      }
    };
    reader.onerror = () => reject(reader.error ?? new Error("Failed to read file"));
    reader.readAsArrayBuffer(file);
  });
}

function uint8ArrayToBase64(bytes: Uint8Array): string {
  let binary = "";
  const chunkSize = 8192;
  for (let i = 0; i < bytes.length; i += chunkSize) {
    const slice = bytes.subarray(i, i + chunkSize);
    binary += String.fromCharCode(...slice);
  }
  return btoa(binary);
}

function detectTorrentFileIsPrivate(bytes: Uint8Array): boolean {
  try {
    let text = "";
    const limit = Math.min(bytes.length, 65_536);
    for (let i = 0; i < limit; i++) {
      text += String.fromCharCode(bytes[i] ?? 0);
    }
    return text.includes("7:privatei1e");
  } catch {
    return false;
  }
}

export const AddTorrentSheet: React.FC<AddTorrentSheetProps> = ({
  open,
  transport,
  capabilities,
  approvedSaveRoots,
  defaultSavePath,
  onApprovedRootAuthorized,
  initialSearchQuery,
  onAdded,
  onClose,
}) => {
  const [sourceKind, setSourceKind] = useState<"magnet" | "file">("magnet");
  const [magnetUri, setMagnetUri] = useState("");
  const [torrentBase64, setTorrentBase64] = useState<string | null>(null);
  const [selectedFileName, setSelectedFileName] = useState<string | null>(null);
  const [selectedFileSize, setSelectedFileSize] = useState<number | null>(null);
  const [selectedFilePrivate, setSelectedFilePrivate] = useState<boolean | null>(null);
  const [isDragOver, setIsDragOver] = useState(false);
  const [extraApprovedRoots, setExtraApprovedRoots] = useState<string[]>([]);
  const [pickingFolder, setPickingFolder] = useState(false);
  const selectableRoots = useMemo(() => {
    const merged: string[] = [];
    for (const root of [...approvedSaveRoots, ...extraApprovedRoots]) {
      if (root && !merged.includes(root)) {
        merged.push(root);
      }
    }
    return merged;
  }, [approvedSaveRoots, extraApprovedRoots]);
  const preferredInitialRoot =
    defaultSavePath && selectableRoots.includes(defaultSavePath)
      ? defaultSavePath
      : (selectableRoots[0] ?? "/downloads");
  const [selectedRoot, setSelectedRoot] = useState<string>(preferredInitialRoot);
  const hasUserChosenRootRef = useRef(false);
  const [useCustomPath, setUseCustomPath] = useState(false);
  const [customPath, setCustomPath] = useState("");
  const [paused, setPaused] = useState(false);
  const [pauseOnMetadata, setPauseOnMetadata] = useState(true);
  const [sequential, setSequential] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const titleId = useId();
  const magnetTabId = useId();
  const fileTabId = useId();
  const magnetPanelId = useId();
  const filePanelId = useId();
  const magnetInputId = useId();
  const fileInputId = useId();
  const saveRootId = useId();
  const saveFolderNoteId = useId();
  const customPathId = useId();

  const magnetTabRef = useRef<HTMLButtonElement | null>(null);
  const fileTabRef = useRef<HTMLButtonElement | null>(null);
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const dragDepthRef = useRef(0);

  const sessionCtx = transport.getSessionContext();
  const isLocalDesktop = sessionCtx.isLocalIpc || sessionCtx.scope === "DesktopUi";
  const canPickLocalFolder = Boolean(transport.pickDirectory) && isLocalDesktop;

  const magnetPreview = useMemo(() => parseMagnetPreview(magnetUri), [magnetUri]);

  useEffect(() => {
    if (selectableRoots.length === 0) return;
    if (!hasUserChosenRootRef.current && defaultSavePath && selectableRoots.includes(defaultSavePath)) {
      if (selectedRoot !== defaultSavePath) {
        setSelectedRoot(defaultSavePath);
      }
      return;
    }
    if (!selectableRoots.includes(selectedRoot)) {
      setSelectedRoot(
        defaultSavePath && selectableRoots.includes(defaultSavePath)
          ? defaultSavePath
          : (selectableRoots[0] ?? "/downloads"),
      );
    }
  }, [selectableRoots, defaultSavePath, selectedRoot]);

  useEffect(() => {
    const queryStr =
      initialSearchQuery ?? (typeof window !== "undefined" ? window.location.search : "");
    if (!queryStr) return;
    const sharedMagnet = extractMagnetFromSearch(queryStr);
    if (sharedMagnet) {
      setSourceKind("magnet");
      setMagnetUri(sharedMagnet);
    }
  }, [initialSearchQuery]);

  if (!open) {
    return null;
  }

  const loadSelectedFile = async (file: File) => {
    setErrorMsg(null);
    try {
      const bytes = await readFileAsBytes(file);
      const b64 = uint8ArrayToBase64(bytes);
      setTorrentBase64(b64);
      setSelectedFileName(file.name);
      setSelectedFileSize(file.size);
      setSelectedFilePrivate(detectTorrentFileIsPrivate(bytes));
    } catch (err) {
      setTorrentBase64(null);
      setSelectedFileName(null);
      setSelectedFileSize(null);
      setSelectedFilePrivate(null);
      setErrorMsg(err instanceof Error ? err.message : "Failed to read .torrent file.");
    }
  };

  const handleFileChange = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    await loadSelectedFile(file);
  };

  const handleClearSelectedFile = () => {
    setTorrentBase64(null);
    setSelectedFileName(null);
    setSelectedFileSize(null);
    setSelectedFilePrivate(null);
    setErrorMsg(null);
    if (fileInputRef.current) {
      fileInputRef.current.value = "";
    }
  };

  const handleDropzoneDragEnter = (e: React.DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    e.stopPropagation();
    dragDepthRef.current += 1;
    setIsDragOver(true);
  };

  const handleDropzoneDragOver = (e: React.DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    e.stopPropagation();
    if (e.dataTransfer) {
      e.dataTransfer.dropEffect = "copy";
    }
    if (!isDragOver) {
      setIsDragOver(true);
    }
  };

  const handleDropzoneDragLeave = (e: React.DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    e.stopPropagation();
    dragDepthRef.current = Math.max(0, dragDepthRef.current - 1);
    if (dragDepthRef.current === 0) {
      setIsDragOver(false);
    }
  };

  const handleDropzoneDrop = async (e: React.DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    e.stopPropagation();
    dragDepthRef.current = 0;
    setIsDragOver(false);
    const file = e.dataTransfer?.files?.[0];
    if (!file) return;
    await loadSelectedFile(file);
  };

  const switchSourceKind = (next: "magnet" | "file", moveFocus = false) => {
    setSourceKind(next);
    setErrorMsg(null);
    setIsDragOver(false);
    dragDepthRef.current = 0;
    if (moveFocus) {
      if (next === "magnet") {
        magnetTabRef.current?.focus();
      } else {
        fileTabRef.current?.focus();
      }
    }
  };

  const handleTabKeyDown = (e: React.KeyboardEvent<HTMLButtonElement>) => {
    if (e.key === "ArrowRight" || e.key === "ArrowLeft") {
      e.preventDefault();
      const next = sourceKind === "magnet" ? "file" : "magnet";
      switchSourceKind(next, true);
    }
  };

  const handlePickFolder = async () => {
    if (!transport.pickDirectory || pickingFolder) return;
    setErrorMsg(null);
    setPickingFolder(true);
    try {
      const picked = await transport.pickDirectory();
      if (!picked) return;
      hasUserChosenRootRef.current = true;
      setExtraApprovedRoots((prev) => (prev.includes(picked) ? prev : [...prev, picked]));
      setSelectedRoot(picked);
      onApprovedRootAuthorized?.(picked);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : "Failed to choose download folder.");
    } finally {
      setPickingFolder(false);
    }
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setErrorMsg(null);

    if (!capabilities.canAddTorrent) {
      setErrorMsg("Your current RBAC scope cannot add torrents.");
      return;
    }

    const effectiveSavePath =
      capabilities.canUseCustomSavePath && useCustomPath ? customPath.trim() : selectedRoot;

    if (!effectiveSavePath) {
      setErrorMsg("Save path is required.");
      return;
    }

    const req: AddTorrentRequest = {
      save_path: effectiveSavePath,
      paused,
      sequential,
      pause_on_metadata: sourceKind === "magnet" ? pauseOnMetadata : false,
    };

    if (sourceKind === "magnet") {
      const cleaned = magnetUri.trim();
      if (!isSafeMagnetUri(cleaned)) {
        setErrorMsg("Enter a valid magnet:? URI.");
        return;
      }
      req.magnet = cleaned;
    } else {
      if (!torrentBase64) {
        setErrorMsg("Choose a .torrent file to upload.");
        return;
      }
      req.torrent_base64 = torrentBase64;
    }

    setSubmitting(true);
    try {
      const resp = await transport.addTorrent(req);
      setMagnetUri("");
      setTorrentBase64(null);
      setSelectedFileName(null);
      setSelectedFileSize(null);
      setSelectedFilePrivate(null);
      onAdded(resp.id);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : "Failed to add torrent.");
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <ModalDialog
      open={open}
      labelledBy={titleId}
      onClose={onClose}
      cardClassName="modal-card add-torrent-dialog"
      cardTestId="add-torrent-sheet"
    >
      <div className="modal-header">
        <div className="add-torrent-header-copy">
          <span className="add-torrent-eyebrow">New Transfer</span>
          <h2 id={titleId} className="modal-title">
            Add Torrent
          </h2>
          <p className="modal-subtitle">Paste a magnet link or drop a .torrent metadata file.</p>
        </div>
        <button
          type="button"
          className="btn-xs btn-ghost modal-close-btn"
          onClick={onClose}
          aria-label="Close"
        >
          ✕
        </button>
      </div>

      <form onSubmit={(e) => void handleSubmit(e)} className="add-torrent-form">
        <div className="add-torrent-scroll-body">
          <div
            className="segmented-switch add-torrent-reveal"
            style={{ "--stagger-index": 0 } as React.CSSProperties}
            role="tablist"
            aria-label="Torrent source"
          >
            <button
              ref={magnetTabRef}
              id={magnetTabId}
              type="button"
              role="tab"
              aria-selected={sourceKind === "magnet"}
              aria-controls={magnetPanelId}
              tabIndex={sourceKind === "magnet" ? 0 : -1}
              className={`tab-btn ${sourceKind === "magnet" ? "is-active" : ""}`}
              onClick={() => switchSourceKind("magnet")}
              onKeyDown={handleTabKeyDown}
            >
              <svg viewBox="0 0 24 24" width="14" height="14" fill="none" aria-hidden="true">
                <path
                  d="M10 13a5 5 0 0 0 7.07 0l2.83-2.83a5 5 0 0 0-7.07-7.07L11 4.93M14 11a5 5 0 0 0-7.07 0L4.1 13.83a5 5 0 1 0 7.07 7.07L13 19.07"
                  stroke="currentColor"
                  strokeWidth="1.8"
                  strokeLinecap="round"
                  strokeLinejoin="round"
                />
              </svg>
              <span>Magnet Link</span>
            </button>
            <button
              ref={fileTabRef}
              id={fileTabId}
              type="button"
              role="tab"
              aria-selected={sourceKind === "file"}
              aria-controls={filePanelId}
              tabIndex={sourceKind === "file" ? 0 : -1}
              className={`tab-btn ${sourceKind === "file" ? "is-active" : ""}`}
              onClick={() => switchSourceKind("file")}
              onKeyDown={handleTabKeyDown}
            >
              <svg viewBox="0 0 24 24" width="14" height="14" fill="none" aria-hidden="true">
                <path
                  d="M14 3H7a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V8l-5-5Z"
                  stroke="currentColor"
                  strokeWidth="1.8"
                  strokeLinecap="round"
                  strokeLinejoin="round"
                />
                <path
                  d="M14 3v5h5M12 17v-6m0 0-2.5 2.5M12 11l2.5 2.5"
                  stroke="currentColor"
                  strokeWidth="1.8"
                  strokeLinecap="round"
                  strokeLinejoin="round"
                />
              </svg>
              <span>.torrent File</span>
            </button>
          </div>

          <section
            className="add-torrent-section add-torrent-reveal"
            style={{ "--stagger-index": 1 } as React.CSSProperties}
          >
            <div className="add-torrent-section-head">
              <span className="add-torrent-section-title">Source</span>
              <span className="add-torrent-section-meta">
                {sourceKind === "magnet" ? "URI" : "Bencode"}
              </span>
            </div>

            {sourceKind === "magnet" ? (
              <div
                key="magnet-panel"
                id={magnetPanelId}
                role="tabpanel"
                aria-labelledby={magnetTabId}
                className="add-torrent-tabpanel"
              >
                <div className="add-torrent-field-group">
                  <div className="add-torrent-field-head">
                    <label htmlFor={magnetInputId} className="add-torrent-field-label">
                      Magnet Link
                    </label>
                    {magnetUri.trim().length > 0 && (
                      <button
                        type="button"
                        className="add-torrent-clear-btn"
                        onClick={() => {
                          setMagnetUri("");
                          setErrorMsg(null);
                        }}
                      >
                        Clear
                      </button>
                    )}
                  </div>
                  <input
                    id={magnetInputId}
                    key="magnet-input"
                    type="text"
                    className="add-torrent-input add-torrent-mono-input"
                    aria-label="Magnet URI"
                    value={magnetUri}
                    onChange={(e) => {
                      setMagnetUri(e.target.value);
                      if (errorMsg) setErrorMsg(null);
                    }}
                    placeholder="magnet:?xt=urn:btih:..."
                    autoCorrect="off"
                    autoCapitalize="none"
                    spellCheck={false}
                  />
                </div>

                {magnetPreview && (
                  <div className="add-torrent-magnet-preview">
                    <div className="add-torrent-magnet-preview-top">
                      <span className="add-torrent-status-dot" aria-hidden="true" />
                      <span className="add-torrent-magnet-name">
                        {magnetPreview.displayName ?? "Valid magnet URI detected"}
                      </span>
                    </div>
                    <div className="add-torrent-magnet-meta tabular-nums">
                      {magnetPreview.infoHash && (
                        <span className="add-torrent-hash-chip">
                          btih:{formatShortHash(magnetPreview.infoHash)}
                        </span>
                      )}
                      <span>
                        {magnetPreview.trackerCount === 0
                          ? "DHT / PEX discovery"
                          : `${magnetPreview.trackerCount} tracker${
                              magnetPreview.trackerCount === 1 ? "" : "s"
                            } listed`}
                      </span>
                    </div>
                  </div>
                )}
              </div>
            ) : (
              <div
                key="file-panel"
                id={filePanelId}
                role="tabpanel"
                aria-labelledby={fileTabId}
                className="add-torrent-tabpanel"
              >
                <div
                  className={`add-torrent-dropzone ${isDragOver ? "is-dragover" : ""}`}
                  onDragEnter={handleDropzoneDragEnter}
                  onDragOver={handleDropzoneDragOver}
                  onDragLeave={handleDropzoneDragLeave}
                  onDrop={(e) => void handleDropzoneDrop(e)}
                >
                  <input
                    ref={fileInputRef}
                    id={fileInputId}
                    key="torrent-file-input"
                    type="file"
                    className="sr-only"
                    aria-label="Torrent File"
                    accept=".torrent,application/x-bittorrent"
                    onChange={(e) => void handleFileChange(e)}
                  />
                  <label htmlFor={fileInputId} className="add-torrent-dropzone-trigger">
                    <span className="add-torrent-dropzone-badge" aria-hidden="true">
                      <svg viewBox="0 0 24 24" width="18" height="18" fill="none">
                        <path
                          d="M12 16V4m0 0-4 4m4-4 4 4M4 17v1a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2v-1"
                          stroke="currentColor"
                          strokeWidth="1.9"
                          strokeLinecap="round"
                          strokeLinejoin="round"
                        />
                      </svg>
                    </span>
                    <span className="add-torrent-dropzone-title">
                      {selectedFileName
                        ? "Drop another .torrent file to replace"
                        : "Drop a .torrent file here, or click to browse"}
                    </span>
                    <span className="add-torrent-dropzone-sub">
                      Single .torrent metadata file (offline bencode inspect)
                    </span>
                  </label>
                </div>

                {selectedFileName && (
                  <>
                    <div className="add-torrent-file-card">
                      <div className="add-torrent-file-card-main">
                        <span className="add-torrent-file-icon" aria-hidden="true">
                          <svg viewBox="0 0 24 24" width="15" height="15" fill="none">
                            <path
                              d="M14 3H7a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V8l-5-5Z"
                              stroke="currentColor"
                              strokeWidth="1.8"
                              strokeLinecap="round"
                              strokeLinejoin="round"
                            />
                            <path
                              d="M14 3v5h5"
                              stroke="currentColor"
                              strokeWidth="1.8"
                              strokeLinecap="round"
                              strokeLinejoin="round"
                            />
                          </svg>
                        </span>
                        <div className="add-torrent-file-copy">
                          <span className="add-torrent-file-name">
                            Loaded: {revealAndEscapeBidi(selectedFileName).safeDisplayName}
                          </span>
                          <span className="add-torrent-file-meta tabular-nums">
                            {selectedFileSize !== null
                              ? `${formatBytes(selectedFileSize)} metadata`
                              : "Ready to queue"}
                          </span>
                        </div>
                      </div>
                      <button
                        type="button"
                        className="add-torrent-clear-btn"
                        onClick={handleClearSelectedFile}
                      >
                        Remove
                      </button>
                    </div>

                    {selectedFilePrivate !== null && (
                      <div
                        className={`add-torrent-privacy-note ${
                          selectedFilePrivate ? "is-private" : "is-public"
                        }`}
                        data-testid="add-torrent-privacy-note"
                      >
                        <svg viewBox="0 0 24 24" width="15" height="15" fill="none" aria-hidden="true">
                          {selectedFilePrivate ? (
                            <path
                              d="M7 11V7a5 5 0 0 1 10 0v4m-9 0h8a2 2 0 0 1 2 2v6a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2v-6a2 2 0 0 1 2-2Z"
                              stroke="currentColor"
                              strokeWidth="1.9"
                              strokeLinecap="round"
                              strokeLinejoin="round"
                            />
                          ) : (
                            <path
                              d="M7 11V7a5 5 0 0 1 9.9-1M8 11h8a2 2 0 0 1 2 2v6a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2v-6a2 2 0 0 1 2-2Z"
                              stroke="currentColor"
                              strokeWidth="1.9"
                              strokeLinecap="round"
                              strokeLinejoin="round"
                            />
                          )}
                        </svg>
                        <div className="add-torrent-privacy-copy">
                          <strong>
                            {selectedFilePrivate ? "Private tracker torrent" : "Public torrent"}
                          </strong>
                          <span className="add-torrent-privacy-detail">
                            {selectedFilePrivate
                              ? "DHT and peer exchange will stay disabled."
                              : "Standard tracker, DHT, and peer exchange."}
                          </span>
                        </div>
                      </div>
                    )}
                  </>
                )}
              </div>
            )}
          </section>

          <section
            className="add-torrent-section add-torrent-reveal"
            style={{ "--stagger-index": 2 } as React.CSSProperties}
          >
            <div className="add-torrent-section-head">
              <span className="add-torrent-section-title">Destination</span>
            </div>

            <div className="add-torrent-field-group">
              <label htmlFor={saveRootId} className="add-torrent-field-label">
                Save Folder
              </label>
              <div className="add-torrent-dest-row">
                <div className="add-torrent-select-wrap">
                  <select
                    id={saveRootId}
                    className="add-torrent-select"
                    aria-label="Save Folder"
                    aria-describedby={!capabilities.canUseCustomSavePath ? saveFolderNoteId : undefined}
                    value={selectedRoot}
                    disabled={capabilities.canUseCustomSavePath && useCustomPath}
                    onChange={(e) => {
                      hasUserChosenRootRef.current = true;
                      setSelectedRoot(e.target.value);
                    }}
                  >
                    {selectableRoots.map((root) => (
                      <option key={root} value={root}>
                        {root}
                      </option>
                    ))}
                  </select>
                  <span className="add-torrent-select-chevron" aria-hidden="true">
                    <svg viewBox="0 0 24 24" width="14" height="14" fill="none">
                      <path
                        d="m6 9 6 6 6-6"
                        stroke="currentColor"
                        strokeWidth="1.9"
                        strokeLinecap="round"
                        strokeLinejoin="round"
                      />
                    </svg>
                  </span>
                </div>
                {canPickLocalFolder && !(capabilities.canUseCustomSavePath && useCustomPath) && (
                  <button
                    type="button"
                    className="btn-compact add-torrent-browse-btn"
                    data-testid="add-torrent-pick-folder-btn"
                    disabled={pickingFolder || submitting}
                    onClick={() => void handlePickFolder()}
                  >
                    {pickingFolder ? "Authorizing..." : "Choose Folder..."}
                  </button>
                )}
              </div>
            </div>

            {capabilities.canUseCustomSavePath ? (
              <div className="add-torrent-custom-path-wrap">
                <label className={`add-torrent-option-row ${useCustomPath ? "is-checked" : ""}`}>
                  <input
                    type="checkbox"
                    checked={useCustomPath}
                    onChange={(e) => setUseCustomPath(e.target.checked)}
                  />
                  <span className="add-torrent-option-copy">
                    <span className="add-torrent-option-title">Use a custom folder path</span>
                    <span className="add-torrent-option-hint">
                      Save outside your approved download folders by entering a custom path.
                    </span>
                  </span>
                </label>
                {useCustomPath && (
                  <input
                    id={customPathId}
                    type="text"
                    className="add-torrent-input add-torrent-mono-input"
                    aria-label="Custom Save Path"
                    value={customPath}
                    onChange={(e) => {
                      setCustomPath(e.target.value);
                      if (errorMsg) setErrorMsg(null);
                    }}
                    placeholder="/mnt/storage/custom"
                    autoCorrect="off"
                    autoCapitalize="none"
                    spellCheck={false}
                  />
                )}
              </div>
            ) : (
              <p
                id={saveFolderNoteId}
                className="add-torrent-confinement-note"
                data-testid="save-root-confinement-note"
              >
                <svg viewBox="0 0 24 24" width="14" height="14" fill="none" aria-hidden="true">
                  <path
                    d="M12 3 5 6v6c0 4.5 3 8.4 7 9.5 4-1.1 7-5 7-9.5V6l-7-3Z"
                    stroke="currentColor"
                    strokeWidth="1.8"
                    strokeLinecap="round"
                    strokeLinejoin="round"
                  />
                </svg>
                <span>
                  {canPickLocalFolder
                    ? "Use Choose Folder... to pick and approve any folder on this PC. Diskrete only writes to folders you approve."
                    : isLocalDesktop
                      ? "Downloads save only to approved download folders. Manage your approved folders in Settings."
                      : "Remote sessions can only save to approved download folders. To approve a new folder, add it in Diskrete on the host PC or sign in with Admin access."}
                </span>
              </p>
            )}
          </section>

          <section
            className="add-torrent-section add-torrent-reveal"
            style={{ "--stagger-index": 3 } as React.CSSProperties}
          >
            <div className="add-torrent-section-head">
              <span className="add-torrent-section-title">Transfer Options</span>
            </div>

            <div className="add-torrent-options-list">
              <label className={`add-torrent-option-row ${paused ? "is-checked" : ""}`}>
                <input
                  type="checkbox"
                  checked={paused}
                  onChange={(e) => setPaused(e.target.checked)}
                />
                <span className="add-torrent-option-copy">
                  <span className="add-torrent-option-title">Add paused</span>
                  <span className="add-torrent-option-hint">
                    Queue transfer without connecting to peers immediately
                  </span>
                </span>
              </label>

              <label className={`add-torrent-option-row ${sequential ? "is-checked" : ""}`}>
                <input
                  type="checkbox"
                  checked={sequential}
                  onChange={(e) => setSequential(e.target.checked)}
                />
                <span className="add-torrent-option-copy">
                  <span className="add-torrent-option-title">Download in order (for streaming)</span>
                  <span className="add-torrent-option-hint">
                    Fetch sequential pieces from start to finish
                  </span>
                </span>
              </label>

              {sourceKind === "magnet" && (
                <label className={`add-torrent-option-row ${pauseOnMetadata ? "is-checked" : ""}`}>
                  <input
                    type="checkbox"
                    checked={pauseOnMetadata}
                    data-testid="preview-magnet-files-checkbox"
                    onChange={(e) => setPauseOnMetadata(e.target.checked)}
                  />
                  <span className="add-torrent-option-copy">
                    <span className="add-torrent-option-title">
                      Choose files before downloading
                    </span>
                    <span className="add-torrent-option-hint">
                      Pause once metadata arrives so you can review and filter files
                    </span>
                  </span>
                </label>
              )}
            </div>
          </section>
        </div>

        {errorMsg && (
          <div className="add-torrent-error-slot">
            <div role="alert" className="error-banner">
              {errorMsg}
            </div>
          </div>
        )}

        <div className="modal-footer add-torrent-footer">
          <button type="button" className="btn-compact" onClick={onClose}>
            Cancel
          </button>
          <button
            type="submit"
            className="btn-primary"
            disabled={submitting || !capabilities.canAddTorrent}
            data-testid="submit-add-torrent-btn"
          >
            {submitting ? "Adding..." : "Add Torrent"}
          </button>
        </div>
      </form>
    </ModalDialog>
  );
};
