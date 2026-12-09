import React, { useEffect, useId, useState } from "react";
import { revealAndEscapeBidi } from "../security/filenameSafety";
import type { RbacCapabilities } from "../security/rbac";
import { isSafeMagnetUri } from "../security/urlSafety";
import type { ControlTransport } from "../transport/ControlTransport";
import type { AddTorrentRequest } from "../types/api";
import { ModalDialog } from "./ModalDialog";

export interface AddTorrentSheetProps {
  open: boolean;
  transport: ControlTransport;
  capabilities: RbacCapabilities;
  approvedSaveRoots: string[];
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
  initialSearchQuery,
  onAdded,
  onClose,
}) => {
  const [sourceKind, setSourceKind] = useState<"magnet" | "file">("magnet");
  const [magnetUri, setMagnetUri] = useState("");
  const [torrentBase64, setTorrentBase64] = useState<string | null>(null);
  const [selectedFileName, setSelectedFileName] = useState<string | null>(null);
  const [selectedFilePrivate, setSelectedFilePrivate] = useState<boolean | null>(null);
  const [selectedRoot, setSelectedRoot] = useState<string>(approvedSaveRoots[0] ?? "/downloads");
  const [useCustomPath, setUseCustomPath] = useState(false);
  const [customPath, setCustomPath] = useState("");
  const [paused, setPaused] = useState(false);
  const [pauseOnMetadata, setPauseOnMetadata] = useState(true);
  const [sequential, setSequential] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const titleId = useId();

  useEffect(() => {
    if (approvedSaveRoots.length > 0 && !approvedSaveRoots.includes(selectedRoot)) {
      setSelectedRoot(approvedSaveRoots[0] ?? "/downloads");
    }
  }, [approvedSaveRoots, selectedRoot]);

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

  const handleFileChange = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    setErrorMsg(null);
    const bytes = await readFileAsBytes(file);
    const b64 = uint8ArrayToBase64(bytes);
    setTorrentBase64(b64);
    setSelectedFileName(file.name);
    setSelectedFilePrivate(detectTorrentFileIsPrivate(bytes));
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
      cardTestId="add-torrent-sheet"
    >
      <div className="modal-header">
        <div>
          <h2 id={titleId}>Add Torrent</h2>
          <p className="muted-text">Paste a magnet link or choose a .torrent file.</p>
        </div>
        <button type="button" className="btn-xs btn-ghost" onClick={onClose} aria-label="Close">
          ✕
        </button>
      </div>

        <form onSubmit={(e) => void handleSubmit(e)} className="modal-body pair-form">
          <div className="segmented-switch" role="tablist" aria-label="Torrent source">
            <button
              type="button"
              role="tab"
              aria-selected={sourceKind === "magnet"}
              className={`tab-btn ${sourceKind === "magnet" ? "is-active" : ""}`}
              onClick={() => {
                setSourceKind("magnet");
                setErrorMsg(null);
              }}
            >
              Magnet Link
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={sourceKind === "file"}
              className={`tab-btn ${sourceKind === "file" ? "is-active" : ""}`}
              onClick={() => {
                setSourceKind("file");
                setErrorMsg(null);
              }}
            >
              .torrent File
            </button>
          </div>

          {sourceKind === "magnet" ? (
            <label key="magnet-field" className="field-label">
              <span>Magnet Link</span>
              <input
                key="magnet-input"
                type="text"
                aria-label="Magnet URI"
                value={magnetUri}
                onChange={(e) => setMagnetUri(e.target.value)}
                placeholder="magnet:?xt=urn:btih:..."
              />
            </label>
          ) : (
            <label key="torrent-file-field" className="field-label">
              <span>Upload .torrent File</span>
              <input
                key="torrent-file-input"
                type="file"
                aria-label="Torrent File"
                accept=".torrent,application/x-bittorrent"
                onChange={(e) => void handleFileChange(e)}
              />
              {selectedFileName && (
                <>
                  <span className="muted-text">
                    Loaded: {revealAndEscapeBidi(selectedFileName).safeDisplayName}
                  </span>
                  {selectedFilePrivate !== null && (
                    <div className="add-torrent-privacy-note" data-testid="add-torrent-privacy-note">
                      <svg viewBox="0 0 24 24" width="14" height="14" fill="none" aria-hidden="true">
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
                      <span>
                        <strong>
                          {selectedFilePrivate ? "Private tracker torrent" : "Public torrent"}
                        </strong>{" "}
                        —{" "}
                        {selectedFilePrivate
                          ? "DHT and peer exchange will stay disabled."
                          : "Standard tracker, DHT, and peer exchange."}
                      </span>
                    </div>
                  )}
                </>
              )}
            </label>
          )}

          <label className="field-label">
            <span>Save Folder</span>
            <select
              aria-label="Save Folder"
              value={selectedRoot}
              disabled={capabilities.canUseCustomSavePath && useCustomPath}
              onChange={(e) => setSelectedRoot(e.target.value)}
            >
              {approvedSaveRoots.map((root) => (
                <option key={root} value={root}>
                  {root}
                </option>
              ))}
            </select>
          </label>

          {capabilities.canUseCustomSavePath ? (
            <div className="custom-path-block">
              <label className="inline-check">
                <input
                  type="checkbox"
                  checked={useCustomPath}
                  onChange={(e) => setUseCustomPath(e.target.checked)}
                />
                <span>Use a custom folder path</span>
              </label>
              {useCustomPath && (
                <input
                  type="text"
                  aria-label="Custom Save Path"
                  value={customPath}
                  onChange={(e) => setCustomPath(e.target.value)}
                  placeholder="/mnt/storage/custom"
                />
              )}
            </div>
          ) : (
            <p className="muted-text" data-testid="save-root-confinement-note">
              Remote sessions can save only to approved folders.
            </p>
          )}

          <div className="toggle-pair">
            <label className="inline-check">
              <input
                type="checkbox"
                checked={paused}
                onChange={(e) => setPaused(e.target.checked)}
              />
              <span>Add paused</span>
            </label>
            <label className="inline-check">
              <input
                type="checkbox"
                checked={sequential}
                onChange={(e) => setSequential(e.target.checked)}
              />
              <span>Download in order (for streaming)</span>
            </label>
            {sourceKind === "magnet" && (
              <label className="inline-check">
                <input
                  type="checkbox"
                  checked={pauseOnMetadata}
                  data-testid="preview-magnet-files-checkbox"
                  onChange={(e) => setPauseOnMetadata(e.target.checked)}
                />
                <span>Choose files before downloading</span>
              </label>
            )}
          </div>

          {errorMsg && (
            <div role="alert" className="error-banner">
              {errorMsg}
            </div>
          )}

          <div className="modal-footer">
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
