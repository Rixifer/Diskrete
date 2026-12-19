import "../styles/cluster-relocate.css";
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
  onApprovedRootAuthorized?: (root: string) => void;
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
  onApprovedRootAuthorized,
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

  const siblings = cluster?.linked_siblings ?? [];
  const siblingCount = siblings.length;
  const totalMembers = siblingCount + 1;
  const sharedFileCount = cluster?.shared_files.length ?? 0;
  const sharedBytes = cluster?.total_shared_bytes ?? 0;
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
        onApprovedRootAuthorized?.(picked);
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
  const normalizedDest = dest.trim();

  return (
    <ModalDialog
      open={open}
      labelledBy={titleId}
      onClose={onClose}
      cardClassName="modal-card modal-wide cluster-relocate-modal"
      cardTestId="cluster-relocate-modal"
    >
      <div className="modal-header">
        <div>
          <span className="cluster-relocate-eyebrow">
            <svg width="13" height="13" viewBox="0 0 16 16" fill="none" aria-hidden="true">
              <path
                d="M2 4.5C2 3.67 2.67 3 3.5 3H6.4L7.7 4.5H12.5C13.33 4.5 14 5.17 14 6V11.5C14 12.33 13.33 13 12.5 13H3.5C2.67 13 2 12.33 2 11.5V4.5Z"
                stroke="currentColor"
                strokeWidth="1.35"
              />
              <path
                d="M6.2 9H10.2M8.7 7.3L10.4 9L8.7 10.7"
                stroke="currentColor"
                strokeWidth="1.35"
                strokeLinecap="round"
                strokeLinejoin="round"
              />
            </svg>
            Linked Cluster Operation
          </span>
          <h1 id={titleId} className="modal-title">
            Relocate Torrent Cluster
          </h1>
          <p className="modal-subtitle">
            Moves all linked sibling torrents atomically to an approved folder while preserving hardlinks.
          </p>
        </div>
        <button
          type="button"
          className="modal-close-btn"
          onClick={onClose}
          aria-label="Close Relocate Cluster"
        >
          ✕
        </button>
      </div>

      <div className="modal-body cluster-relocate-body">
        {!capabilities.canManageAutomation ? (
          <>
            <div role="alert" className="error-banner" data-testid="cluster-relocate-rbac-denied">
              Cluster relocation requires Desktop UI or Admin access.
            </div>
            <div className="modal-footer cluster-relocate-footer">
              <div className="cluster-footer-actions">
                <button type="button" className="cluster-relocate-cancel" onClick={onClose}>
                  Close
                </button>
              </div>
            </div>
          </>
        ) : (
          <>
            <section className="cluster-relocate-summary" data-testid="cluster-relocate-summary">
              <div className="cluster-impact-strip">
                <div className="cluster-impact-tile">
                  <span className="cluster-impact-label">Cluster Members</span>
                  <span className="cluster-impact-value tabular-nums">
                    {totalMembers} torrent{totalMembers === 1 ? "" : "s"}
                  </span>
                  <span className="cluster-impact-sub tabular-nums">
                    {siblingCount === 0
                      ? "Standalone torrent"
                      : `${siblingCount} linked sibling${siblingCount === 1 ? "" : "s"}`}
                  </span>
                </div>

                <div className="cluster-impact-tile">
                  <span className="cluster-impact-label">Shared Hardlinks</span>
                  <span className="cluster-impact-value tabular-nums">
                    {cluster ? formatBytes(sharedBytes) : "Pending"}
                  </span>
                  <span
                    className={`cluster-impact-sub tabular-nums${
                      cluster?.has_same_path_overlap ? " is-crimson" : ""
                    }`}
                  >
                    {cluster?.has_same_path_overlap
                      ? "Same-path overlap detected"
                      : `${sharedFileCount} shared file${sharedFileCount === 1 ? "" : "s"}`}
                  </span>
                </div>

                <div className="cluster-impact-tile">
                  <span className="cluster-impact-label">Transfer Strategy</span>
                  <span className="cluster-impact-value">
                    {forceCrossVolumeCopy ? "Cross-volume copy" : "Atomic link move"}
                  </span>
                  <span className="cluster-impact-sub">
                    {forceCrossVolumeCopy ? "Verified copy + rename" : "Hardlinks stay intact"}
                  </span>
                </div>
              </div>

              <div className="cluster-context-well">
                <div className="cluster-context-row">
                  <span className="cluster-context-key">Target Torrent</span>
                  <span className="cluster-context-val tabular-nums" dir="ltr">
                    #{torrent.id} · {safeTorrentName.safeDisplayName}
                    {safeTorrentName.bidiMarkers.length > 0 && (
                      <span className="badge badge-danger">BiDi</span>
                    )}
                  </span>
                </div>
                <div className="cluster-context-row">
                  <span className="cluster-context-key">Current Save Folder</span>
                  <code className="cluster-context-path" dir="ltr">
                    {safeSavePath.safeDisplayName}
                    {safeSavePath.bidiMarkers.length > 0 && (
                      <span className="badge badge-danger">BiDi</span>
                    )}
                  </code>
                </div>
              </div>
            </section>

            {siblings.length > 0 ? (
              <section
                className="cluster-siblings-panel"
                aria-label="Affected sibling torrents"
                data-testid="cluster-relocate-siblings"
              >
                <div className="cluster-siblings-head">
                  <span className="cluster-siblings-title">Affected Sibling Torrents</span>
                  <span className="cluster-siblings-count tabular-nums">
                    {siblings.length} linked
                  </span>
                </div>
                <ul className="cluster-siblings-scroll">
                  {siblings.map((sib) => {
                    const sibName = revealAndEscapeBidi(sib.name);
                    const sibPath = revealAndEscapeBidi(sib.save_path);
                    const hasBidi =
                      sibName.bidiMarkers.length > 0 || sibPath.bidiMarkers.length > 0;
                    return (
                      <li key={sib.torrent_id} className="cluster-sibling-card">
                        <div className="cluster-sibling-main">
                          <span className="cluster-sibling-name tabular-nums" dir="ltr">
                            #{sib.torrent_id} {sibName.safeDisplayName}
                            {hasBidi && <span className="badge badge-danger">BiDi</span>}
                          </span>
                          <span className="cluster-sibling-path" dir="ltr">
                            {sibPath.safeDisplayName}
                          </span>
                        </div>
                        <div className="cluster-sibling-meta tabular-nums">
                          <span className="cluster-sibling-metrics">
                            {sib.shared_file_count} file{sib.shared_file_count === 1 ? "" : "s"} ·{" "}
                            {formatBytes(sib.shared_bytes)}
                          </span>
                          {sib.same_path_overlap && (
                            <span className="cluster-overlap-tag">Same path</span>
                          )}
                        </div>
                      </li>
                    );
                  })}
                </ul>
              </section>
            ) : (
              <p className="cluster-standalone-note">
                {cluster
                  ? "No linked sibling torrents detected; only this torrent will be moved."
                  : "Linked sibling inspection is not loaded; the engine will still relocate any linked members atomically."}
              </p>
            )}

            <form
              noValidate
              onSubmit={(e) => void handleSubmit(e)}
              className="cluster-relocate-form"
              data-testid="cluster-relocate-form"
            >
              <div className="cluster-dest-well">
                <div className="cluster-dest-label-row">
                  <label htmlFor={destId} className="cluster-dest-label">
                    Destination Folder{" "}
                    <span className="cluster-dest-req" aria-hidden="true">
                      *
                    </span>
                  </label>
                  <span className="cluster-dest-badge">Approved download folders</span>
                </div>

                <div className="cluster-dest-input-row">
                  <input
                    ref={destInputRef}
                    id={destId}
                    name="dest"
                    type="text"
                    required
                    className="cluster-dest-input"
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
                      className="btn-compact cluster-dest-browse"
                      onClick={() => void handleBrowse()}
                      data-testid="cluster-relocate-browse-btn"
                    >
                      Browse...
                    </button>
                  )}
                </div>

                {approvedSaveRoots.length > 0 && (
                  <div className="cluster-root-chips-row">
                    {approvedSaveRoots.map((root) => {
                      const isSelected = normalizedDest === root;
                      return (
                        <button
                          key={root}
                          type="button"
                          className={`cluster-root-chip${isSelected ? " is-selected" : ""}`}
                          dir="ltr"
                          onClick={() => {
                            setDest(root);
                            setDestTouched(true);
                            setDestError(null);
                          }}
                        >
                          {revealAndEscapeBidi(root).safeDisplayName}
                        </button>
                      );
                    })}
                  </div>
                )}

                <span id={destHelpId} className="cluster-dest-help">
                  Must be inside an approved download folder
                  {approvedSaveRoots.length > 0
                    ? `: ${approvedSaveRoots.map((r) => revealAndEscapeBidi(r).safeDisplayName).join(", ")}`
                    : "."}
                </span>

                {destError && (
                  <span
                    id={destErrId}
                    className="cluster-dest-error"
                    data-testid="cluster-relocate-dest-error"
                  >
                    <svg width="13" height="13" viewBox="0 0 16 16" fill="none" aria-hidden="true">
                      <circle cx="8" cy="8" r="6.25" stroke="currentColor" strokeWidth="1.4" />
                      <path
                        d="M8 4.8V8.4M8 10.9H8.01"
                        stroke="currentColor"
                        strokeWidth="1.5"
                        strokeLinecap="round"
                      />
                    </svg>
                    {destError}
                  </span>
                )}
              </div>

              <label className="cluster-option-card" htmlFor={crossVolId}>
                <input
                  id={crossVolId}
                  name="force_cross_volume_copy"
                  type="checkbox"
                  checked={forceCrossVolumeCopy}
                  onChange={(e) => setForceCrossVolumeCopy(e.target.checked)}
                  data-testid="cluster-relocate-cross-volume-checkbox"
                />
                <span className="cluster-option-copy">
                  <span className="cluster-option-title">
                    Allow verified copy + rename across volumes (force cross-volume copy)
                  </span>
                  <span className="cluster-option-hint">
                    Required only when destination resides on a different filesystem or drive.
                  </span>
                </span>
              </label>

              {submitError && (
                <div role="alert" className="error-banner" data-testid="cluster-relocate-error">
                  {submitError}
                </div>
              )}

              {result && (
                <div
                  role="status"
                  className="cluster-relocate-result"
                  data-testid="cluster-relocate-result"
                >
                  <div className="cluster-result-header">
                    <svg width="16" height="16" viewBox="0 0 16 16" fill="none" aria-hidden="true">
                      <circle cx="8" cy="8" r="6.25" stroke="currentColor" strokeWidth="1.4" />
                      <path
                        d="M5.2 8.2L7.1 10.1L10.9 6.1"
                        stroke="currentColor"
                        strokeWidth="1.5"
                        strokeLinecap="round"
                        strokeLinejoin="round"
                      />
                    </svg>
                    <strong className="cluster-result-title tabular-nums" dir="ltr">
                      Moved {result.moved_members.length} torrent(s) to{" "}
                      {revealAndEscapeBidi(result.destination).safeDisplayName}
                    </strong>
                  </div>

                  <div
                    className="cluster-result-stats tabular-nums"
                    data-testid="cluster-relocate-stats"
                  >
                    <span
                      className="cluster-result-stat"
                      data-testid="cluster-relocate-same-vol-linked"
                    >
                      Same-volume linked: {result.same_volume_linked}
                    </span>
                    <span
                      className="cluster-result-stat"
                      data-testid="cluster-relocate-same-vol-renamed"
                    >
                      Same-volume renamed: {result.same_volume_renamed}
                    </span>
                    <span
                      className="cluster-result-stat"
                      data-testid="cluster-relocate-cross-vol-copied"
                    >
                      Cross-volume copied: {result.cross_volume_copied}
                    </span>
                    {result.cross_volume_linked > 0 && (
                      <span className="cluster-result-stat">
                        Cross-volume linked: {result.cross_volume_linked}
                      </span>
                    )}
                    {result.bytes_copied > 0 && (
                      <span className="cluster-result-stat">
                        Copied: {formatBytes(result.bytes_copied)}
                      </span>
                    )}
                  </div>

                  {result.moved_members.length > 0 && (
                    <div className="cluster-members-wrap">
                      <table
                        className="cluster-members-table tabular-nums"
                        data-testid="cluster-relocate-members"
                      >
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
                            const hasRowBidi =
                              mName.bidiMarkers.length > 0 ||
                              mOld.bidiMarkers.length > 0 ||
                              mNew.bidiMarkers.length > 0;
                            return (
                              <tr key={member.torrent_id}>
                                <td dir="ltr">
                                  #{member.torrent_id} {mName.safeDisplayName}{" "}
                                  {hasRowBidi && (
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

              <div className="modal-footer cluster-relocate-footer">
                <span className="cluster-footer-note">
                  Atomic move across all linked members
                </span>
                <div className="cluster-footer-actions">
                  <button
                    type="button"
                    className="cluster-relocate-cancel"
                    onClick={onClose}
                  >
                    {result ? "Done" : "Cancel"}
                  </button>
                  <button
                    type="submit"
                    className="btn-primary cluster-relocate-submit"
                    disabled={submitting || !transport.relocateTorrentCluster}
                    data-testid="cluster-relocate-submit-btn"
                  >
                    {submitting ? "Relocating..." : "Relocate Cluster"}
                  </button>
                </div>
              </div>
            </form>
          </>
        )}
      </div>
    </ModalDialog>
  );
};
