import React, { useEffect, useId, useRef, useState } from "react";
import { revealAndEscapeBidi } from "../security/filenameSafety";
import type { RbacCapabilities } from "../security/rbac";
import type { ControlTransport } from "../transport/ControlTransport";
import type {
  ClusterRelocateResponse,
  TorrentClusterView,
  TorrentView,
} from "../types/api";
import { formatBytes } from "../utils/format";
import { ModalDialog } from "./ModalDialog";

export interface ClusterRelocateModalProps {
  open: boolean;
  torrent: TorrentView;
  cluster: TorrentClusterView | null;
  transport: ControlTransport;
  capabilities: RbacCapabilities;
  approvedSaveRoots: string[];
  onRelocated?: (resp: ClusterRelocateResponse) => void;
  onNotify?: (message: string, tone?: "info" | "success" | "warn") => void;
  onClose: () => void;
}

function hasControlChars(raw: string): boolean {
  for (let i = 0; i < raw.length; i += 1) {
    const code = raw.charCodeAt(i);
    if (code < 0x20 || code === 0x7f) {
      return true;
    }
  }
  return false;
}

function validateDestinationPath(raw: string): string | null {
  const trimmed = raw.trim();
  if (!trimmed) {
    return "Destination folder is required.";
  }
  if (hasControlChars(trimmed)) {
    return "Destination folder contains invalid control characters.";
  }
  if (trimmed.split(/[/\\]/).some((seg) => seg === "..")) {
    return "Destination folder cannot contain '..' traversal segments.";
  }
  return null;
}

export const ClusterRelocateModal: React.FC<ClusterRelocateModalProps> = ({
  open,
  torrent,
  cluster,
  transport,
  capabilities,
  approvedSaveRoots,
  onRelocated,
  onNotify,
  onClose,
}) => {
  const titleId = useId();
  const destId = useId();
  const destHelpId = useId();
  const destErrId = useId();
  const crossVolId = useId();

  const destInputRef = useRef<HTMLInputElement | null>(null);

  const [dest, setDest] = useState("");
  const [destTouched, setDestTouched] = useState(false);
  const [destError, setDestError] = useState<string | null>(null);
  const [forceCrossVolumeCopy, setForceCrossVolumeCopy] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [submitError, setSubmitError] = useState<string | null>(null);
  const [result, setResult] = useState<ClusterRelocateResponse | null>(null);

  useEffect(() => {
    if (!open) return;
    setDest("");
    setDestTouched(false);
    setDestError(null);
    setForceCrossVolumeCopy(false);
    setSubmitting(false);
    setSubmitError(null);
    setResult(null);
  }, [open, torrent.id]);

  const siblingCount = cluster?.linked_siblings.length ?? 0;
  const safeTorrentName = revealAndEscapeBidi(torrent.name);
  const safeSavePath = revealAndEscapeBidi(torrent.save_path);

  const handleBrowse = async () => {
    if (!transport.pickDirectory) return;
    try {
      const picked = await transport.pickDirectory();
      if (picked) {
        setDest(picked);
        setDestTouched(true);
        setDestError(validateDestinationPath(picked));
      }
    } catch (err) {
      setSubmitError(err instanceof Error ? err.message : "Folder selection failed");
    }
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setSubmitError(null);

    if (!capabilities.canManageAutomation || !transport.relocateTorrentCluster) {
      setSubmitError("Cluster relocation requires Desktop UI or Admin access.");
      return;
    }

    const errMsg = validateDestinationPath(dest);
    setDestTouched(true);
    setDestError(errMsg);
    if (errMsg) {
      destInputRef.current?.focus();
      return;
    }

    setSubmitting(true);
    try {
      const resp = await transport.relocateTorrentCluster(torrent.id, {
        dest: dest.trim(),
        force_cross_volume_copy: forceCrossVolumeCopy,
      });
      setResult(resp);
      onNotify?.(
        `Relocated ${resp.moved_members.length} torrent(s) to ${revealAndEscapeBidi(resp.destination).safeDisplayName}`,
        "success",
      );
      onRelocated?.(resp);
    } catch (err) {
      setSubmitError(err instanceof Error ? err.message : "Cluster relocation failed");
    } finally {
      setSubmitting(false);
    }
  };

  const describedByIds = [destHelpId, destError ? destErrId : null].filter(Boolean).join(" ");

  return (
    <ModalDialog
      open={open}
      labelledBy={titleId}
      onClose={onClose}
      cardClassName="modal-card modal-wide"
      cardTestId="cluster-relocate-modal"
    >
      <div className="modal-header">
        <div>
          <h1 id={titleId} className="modal-title">
            Relocate Torrent Cluster
          </h1>
          <p className="muted-text">
            Moves all linked sibling torrents atomically to an approved folder while preserving hardlinks.
          </p>
        </div>
        <button
          type="button"
          className="btn-xs btn-ghost"
          onClick={onClose}
          aria-label="Close Relocate Cluster"
        >
          ✕
        </button>
      </div>

      <div className="modal-body">
        {!capabilities.canManageAutomation ? (
          <div role="alert" className="error-banner" data-testid="cluster-relocate-rbac-denied">
            Cluster relocation requires Desktop UI or Admin access.
          </div>
        ) : (
          <>
            <div className="create-result-card" data-testid="cluster-relocate-summary">
              <div className="kv-row">
                <span className="kv-key">Target Torrent</span>
                <span className="kv-val" dir="ltr">
                  #{torrent.id} · {safeTorrentName.safeDisplayName}
                  {safeTorrentName.bidiMarkers.length > 0 && (
                    <span className="badge badge-danger">BiDi</span>
                  )}
                </span>
              </div>
              <div className="kv-row">
                <span className="kv-key">Current Save Folder</span>
                <code className="kv-val mono-wrap" dir="ltr">
                  {safeSavePath.safeDisplayName}
                </code>
              </div>
              <div className="kv-row">
                <span className="kv-key">Cluster Members</span>
                <span className="kv-val">
                  {siblingCount + 1} torrent{siblingCount === 0 ? "" : "s"} ({siblingCount} linked
                  sibling{siblingCount === 1 ? "" : "s"})
                </span>
              </div>
            </div>

            <form
              noValidate
              onSubmit={(e) => void handleSubmit(e)}
              className="lifecycle-form"
              data-testid="cluster-relocate-form"
            >
              <div className="field-label">
                <label htmlFor={destId}>
                  Destination Folder <span aria-hidden="true">*</span>
                </label>
                <div className="create-path-row">
                  <input
                    ref={destInputRef}
                    id={destId}
                    name="dest"
                    type="text"
                    required
                    value={dest}
                    placeholder={approvedSaveRoots[0] ?? "/downloads/library"}
                    autoComplete="off"
                    autoCorrect="off"
                    autoCapitalize="none"
                    spellCheck={false}
                    enterKeyHint="done"
                    aria-invalid={destError ? "true" : "false"}
                    aria-describedby={describedByIds || undefined}
                    onChange={(e) => {
                      setDest(e.target.value);
                      if (destError) setDestError(null);
                    }}
                    onBlur={() => {
                      if (destTouched) {
                        setDestError(validateDestinationPath(dest));
                      }
                    }}
                    data-testid="cluster-relocate-dest-input"
                  />
                  {transport.pickDirectory && (
                    <button
                      type="button"
                      className="btn-compact"
                      onClick={() => void handleBrowse()}
                      data-testid="cluster-relocate-browse-btn"
                    >
                      Browse...
                    </button>
                  )}
                </div>
                <span id={destHelpId} className="muted-text">
                  Must remain inside an approved save folder
                  {approvedSaveRoots.length > 0
                    ? `: ${approvedSaveRoots.map((r) => revealAndEscapeBidi(r).safeDisplayName).join(", ")}`
                    : "."}
                </span>
                {approvedSaveRoots.length > 0 && (
                  <div className="cluster-root-chips">
                    {approvedSaveRoots.map((root) => (
                      <button
                        key={root}
                        type="button"
                        className="btn-xs"
                        dir="ltr"
                        onClick={() => {
                          setDest(root);
                          setDestTouched(true);
                          setDestError(null);
                        }}
                      >
                        {revealAndEscapeBidi(root).safeDisplayName}
                      </button>
                    ))}
                  </div>
                )}
                {destError && (
                  <span
                    id={destErrId}
                    className="field-error"
                    data-testid="cluster-relocate-dest-error"
                  >
                    {destError}
                  </span>
                )}
              </div>

              <div className="field-label">
                <label className="inline-check" htmlFor={crossVolId}>
                  <input
                    id={crossVolId}
                    name="force_cross_volume_copy"
                    type="checkbox"
                    checked={forceCrossVolumeCopy}
                    onChange={(e) => setForceCrossVolumeCopy(e.target.checked)}
                    data-testid="cluster-relocate-cross-volume-checkbox"
                  />
                  <span>
                    Allow verified copy + rename across volumes (force cross-volume copy)
                  </span>
                </label>
              </div>

              {submitError && (
                <div role="alert" className="error-banner" data-testid="cluster-relocate-error">
                  {submitError}
                </div>
              )}

              <div className="lifecycle-actions-row">
                <button
                  type="submit"
                  className="btn-primary btn-compact"
                  disabled={submitting || !transport.relocateTorrentCluster}
                  data-testid="cluster-relocate-submit-btn"
                >
                  {submitting ? "Relocating..." : "Relocate Cluster"}
                </button>
              </div>
            </form>

            {result && (
              <div
                role="status"
                className="success-banner lifecycle-form"
                data-testid="cluster-relocate-result"
              >
                <strong dir="ltr">
                  Moved {result.moved_members.length} torrent(s) to{" "}
                  {revealAndEscapeBidi(result.destination).safeDisplayName}
                </strong>
                <div className="migration-summary-badges" data-testid="cluster-relocate-stats">
                  <span
                    className="badge badge-neutral"
                    data-testid="cluster-relocate-same-vol-linked"
                  >
                    Same-volume linked: {result.same_volume_linked}
                  </span>
                  <span
                    className="badge badge-neutral"
                    data-testid="cluster-relocate-same-vol-renamed"
                  >
                    Same-volume renamed: {result.same_volume_renamed}
                  </span>
                  <span
                    className="badge badge-neutral"
                    data-testid="cluster-relocate-cross-vol-copied"
                  >
                    Cross-volume copied: {result.cross_volume_copied}
                  </span>
                  {result.cross_volume_linked > 0 && (
                    <span className="badge badge-neutral">
                      Cross-volume linked: {result.cross_volume_linked}
                    </span>
                  )}
                  {result.bytes_copied > 0 && (
                    <span className="badge badge-neutral">
                      Copied: {formatBytes(result.bytes_copied)}
                    </span>
                  )}
                </div>

                {result.moved_members.length > 0 && (
                  <div className="migration-preview-table-wrap">
                    <table className="migration-preview-table" data-testid="cluster-relocate-members">
                      <thead>
                        <tr>
                          <th scope="col">Torrent</th>
                          <th scope="col">Previous Path</th>
                          <th scope="col">New Path</th>
                        </tr>
                      </thead>
                      <tbody>
                        {result.moved_members.map((member) => {
                          const mName = revealAndEscapeBidi(member.name);
                          const mOld = revealAndEscapeBidi(member.old_save_path);
                          const mNew = revealAndEscapeBidi(member.new_save_path);
                          return (
                            <tr key={member.torrent_id}>
                              <td dir="ltr">
                                #{member.torrent_id} {mName.safeDisplayName}{" "}
                                {mName.bidiMarkers.length > 0 && (
                                  <span className="badge badge-danger">BiDi</span>
                                )}
                              </td>
                              <td className="migration-item-path" dir="ltr">
                                {mOld.safeDisplayName}
                              </td>
                              <td className="migration-item-path" dir="ltr">
                                {mNew.safeDisplayName}
                              </td>
                            </tr>
                          );
                        })}
                      </tbody>
                    </table>
                  </div>
                )}
              </div>
            )}
          </>
        )}
      </div>

      <div className="modal-footer">
        <button type="button" className="btn-compact" onClick={onClose}>
          Close
        </button>
      </div>
    </ModalDialog>
  );
};
