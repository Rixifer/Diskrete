import React, { useEffect, useId, useRef, useState } from "react";
import "../styles/cluster-delete.css";
import { revealAndEscapeBidi } from "../security/filenameSafety";
import type { RbacCapabilities } from "../security/rbac";
import { ApiTransportError, type ControlTransport } from "../transport/ControlTransport";
import type {
  ClusterDeleteMode,
  ClusterSiblingSummary,
  RemoveTorrentResponse,
  TorrentClusterView,
} from "../types/api";
import { formatBytes } from "../utils/format";
import { ModalDialog } from "./ModalDialog";

export interface ClusterDeleteTarget {
  torrentId: number;
  torrentName: string;
  initialCluster?: TorrentClusterView;
  initialSiblings?: ClusterSiblingSummary[];
  fromConflict?: boolean;
}

export interface ClusterDeleteModalProps {
  target: ClusterDeleteTarget | null;
  transport: ControlTransport;
  capabilities: RbacCapabilities;
  onDeleted: (target: ClusterDeleteTarget, resp: RemoveTorrentResponse) => void;
  onClose: () => void;
}

export function isLinkedClusterConflict(err: unknown): err is ApiTransportError {
  return err instanceof ApiTransportError && err.status === 409 && err.code === "linked_cluster_conflict";
}

export function formatClusterDeleteToast(torrentName: string, resp: RemoveTorrentResponse): string {
  if (resp.delete_mode === "delete_entire_cluster") {
    const count = resp.removed_ids?.length ?? 1;
    return `Deleted cluster (${count} torrent${count === 1 ? "" : "s"}, ${resp.unlinked_files ?? 0} file(s))`;
  }
  if (resp.delete_mode === "unlink_torrent_only") {
    return `Removed ${torrentName}; preserved ${resp.preserved_shared_paths ?? 0} shared path(s)`;
  }
  return `Removed ${torrentName} and deleted files`;
}

export const ClusterDeleteModal: React.FC<ClusterDeleteModalProps> = ({
  target,
  transport,
  capabilities,
  onDeleted,
  onClose,
}) => {
  const titleId = useId();
  const unlinkId = useId();
  const entireId = useId();
  const confirmId = useId();
  const confirmErrId = useId();

  const confirmCheckboxRef = useRef<HTMLInputElement | null>(null);

  const [siblings, setSiblings] = useState<ClusterSiblingSummary[]>([]);
  const [loadingSiblings, setLoadingSiblings] = useState(false);
  const [deleteMode, setDeleteMode] = useState<ClusterDeleteMode>("unlink_torrent_only");
  const [confirmEntire, setConfirmEntire] = useState(false);
  const [confirmError, setConfirmError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);
  const [submitError, setSubmitError] = useState<string | null>(null);

  useEffect(() => {
    if (!target) {
      setSiblings([]);
      setLoadingSiblings(false);
      return;
    }
    setDeleteMode("unlink_torrent_only");
    setConfirmEntire(false);
    setConfirmError(null);
    setSubmitting(false);
    setSubmitError(null);

    const seeded =
      target.initialSiblings && target.initialSiblings.length > 0
        ? target.initialSiblings
        : target.initialCluster?.linked_siblings ?? [];
    setSiblings(seeded);

    if (
      seeded.length === 0 &&
      target.fromConflict &&
      capabilities.canInspectCluster &&
      transport.getTorrentCluster
    ) {
      let cancelled = false;
      setLoadingSiblings(true);
      transport
        .getTorrentCluster(target.torrentId)
        .then((view) => {
          if (!cancelled) {
            setSiblings(view.linked_siblings);
          }
        })
        .catch(() => undefined)
        .finally(() => {
          if (!cancelled) {
            setLoadingSiblings(false);
          }
        });
      return () => {
        cancelled = true;
      };
    }
    return undefined;
  }, [target, capabilities.canInspectCluster, transport]);

  if (!target) {
    return null;
  }

  const safeTargetName = revealAndEscapeBidi(target.torrentName);
  const canDeleteEntireCluster = capabilities.canManageAutomation;
  const totalSharedBytes =
    target.initialCluster?.total_shared_bytes ??
    siblings.reduce((sum, sib) => sum + sib.shared_bytes, 0);
  const totalSharedFileLinks = siblings.reduce((sum, sib) => sum + sib.shared_file_count, 0);
  const samePathCount = siblings.filter((sib) => sib.same_path_overlap).length;

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setSubmitError(null);
    setConfirmError(null);

    if (deleteMode === "delete_entire_cluster") {
      if (!canDeleteEntireCluster) {
        setSubmitError("Deleting files across the entire cluster requires Desktop UI or Admin access.");
        return;
      }
      if (!confirmEntire) {
        setConfirmError("Confirm deletion across all listed sibling torrents before continuing.");
        confirmCheckboxRef.current?.focus();
        return;
      }
    }

    setSubmitting(true);
    try {
      const resp = await transport.removeTorrent(target.torrentId, true, deleteMode);
      onDeleted(target, resp);
    } catch (err) {
      setSubmitError(err instanceof Error ? err.message : "Failed to remove torrent");
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <ModalDialog
      open={Boolean(target)}
      labelledBy={titleId}
      onClose={onClose}
      cardClassName="modal-card modal-wide cluster-delete-modal"
      cardTestId="cluster-delete-modal"
    >
      <div className="modal-header">
        <div>
          <div className="cluster-delete-eyebrow-row">
            <span
              className={
                target.fromConflict
                  ? "cluster-delete-eyebrow"
                  : "cluster-delete-eyebrow is-preventive"
              }
            >
              <svg
                width="12"
                height="12"
                viewBox="0 0 16 16"
                fill="none"
                aria-hidden="true"
              >
                <path
                  d="M8 1.5L14.5 13H1.5L8 1.5Z"
                  stroke="currentColor"
                  strokeWidth="1.5"
                  strokeLinejoin="round"
                />
                <path
                  d="M8 6.2V9.3M8 11.4V11.6"
                  stroke="currentColor"
                  strokeWidth="1.5"
                  strokeLinecap="round"
                />
              </svg>
              {target.fromConflict ? "409 Conflict Resolution" : "Cluster Protection"}
            </span>
            <span className="cluster-delete-target-chip">#{target.torrentId}</span>
          </div>
          <h1 id={titleId} className="modal-title">
            Linked Cluster Files Detected
          </h1>
          <p className="cluster-delete-subtitle" dir="ltr">
            <strong>{safeTargetName.safeDisplayName}</strong>{" "}
            {safeTargetName.bidiMarkers.length > 0 && (
              <span className="badge badge-danger">BiDi</span>
            )}{" "}
            shares local files with{" "}
            <span className="tabular-nums">
              {siblings.length > 0 ? siblings.length : "linked"}
            </span>{" "}
            sibling torrent{siblings.length === 1 ? "" : "s"}. Choose how to handle shared files.
          </p>
        </div>
        <button
          type="button"
          className="btn-xs btn-ghost modal-close-btn"
          onClick={onClose}
          aria-label="Close Cluster Delete Confirmation"
        >
          <svg width="13" height="13" viewBox="0 0 16 16" fill="none" aria-hidden="true">
            <path
              d="M4 4L12 12M12 4L4 12"
              stroke="currentColor"
              strokeWidth="1.7"
              strokeLinecap="round"
            />
          </svg>
        </button>
      </div>

      <div className="modal-body">
        {target.fromConflict && (
          <div
            role="status"
            className="cluster-delete-conflict-banner"
            data-testid="cluster-delete-conflict-banner"
          >
            <svg
              className="cluster-delete-conflict-icon"
              width="16"
              height="16"
              viewBox="0 0 16 16"
              fill="none"
              aria-hidden="true"
            >
              <path
                d="M8 1.5L14 4V8.3C14 11.7 11.5 14 8 14.8C4.5 14 2 11.7 2 8.3V4L8 1.5Z"
                stroke="currentColor"
                strokeWidth="1.4"
                strokeLinejoin="round"
              />
              <path
                d="M8 5.2V8.5M8 10.7V11"
                stroke="currentColor"
                strokeWidth="1.5"
                strokeLinecap="round"
              />
            </svg>
            <div>
              Server blocked blind file deletion (<code>linked_cluster_conflict</code>) to protect
              linked sibling torrents.
            </div>
          </div>
        )}

        {siblings.length > 0 && (
          <div className="cluster-delete-stats-grid tabular-nums">
            <div className="cluster-delete-stat-tile">
              <span className="cluster-delete-stat-label">Cluster Members</span>
              <span className="cluster-delete-stat-val">
                {siblings.length + 1} torrent{siblings.length + 1 === 1 ? "" : "s"}
              </span>
              <span className="cluster-delete-stat-sub">
                1 target + {siblings.length} sibling{siblings.length === 1 ? "" : "s"}
              </span>
            </div>
            <div className="cluster-delete-stat-tile">
              <span className="cluster-delete-stat-label">Shared Data</span>
              <span className="cluster-delete-stat-val is-slate">
                {formatBytes(totalSharedBytes)}
              </span>
              <span className="cluster-delete-stat-sub">
                {totalSharedFileLinks} linked file reference{totalSharedFileLinks === 1 ? "" : "s"}
              </span>
            </div>
            <div className="cluster-delete-stat-tile">
              <span className="cluster-delete-stat-label">Path Overlap</span>
              <span
                className={
                  samePathCount > 0
                    ? "cluster-delete-stat-val is-crimson"
                    : "cluster-delete-stat-val"
                }
              >
                {samePathCount > 0
                  ? `${samePathCount} same-path`
                  : "Hardlinks only"}
              </span>
              <span className="cluster-delete-stat-sub">
                {samePathCount > 0
                  ? "Shares identical save path"
                  : "Isolated sibling folders"}
              </span>
            </div>
          </div>
        )}

        {loadingSiblings ? (
          <p className="cluster-delete-empty-note">Loading linked sibling torrents...</p>
        ) : siblings.length > 0 ? (
          <div className="cluster-delete-siblings-card" data-testid="cluster-delete-siblings">
            <div className="cluster-delete-siblings-head">
              <h2 className="cluster-delete-siblings-title">Affected Sibling Torrents</h2>
              <span className="cluster-delete-siblings-count">
                {siblings.length} sibling{siblings.length === 1 ? "" : "s"}
              </span>
            </div>
            <div className="cluster-delete-table-wrap">
              <table className="cluster-delete-table">
                <thead>
                  <tr>
                    <th scope="col">Sibling Torrent</th>
                    <th scope="col">Save Folder</th>
                    <th scope="col">Shared Files</th>
                  </tr>
                </thead>
                <tbody>
                  {siblings.map((sib) => {
                    const sibName = revealAndEscapeBidi(sib.name);
                    const sibPath = revealAndEscapeBidi(sib.save_path);
                    const hasBidi = sibName.bidiMarkers.length > 0 || sibPath.bidiMarkers.length > 0;
                    return (
                      <tr key={sib.torrent_id}>
                        <td dir="ltr">
                          <div className="cluster-delete-sib-name-wrap">
                            <span className="cluster-delete-sib-id">#{sib.torrent_id}</span>
                            <span className="cluster-delete-sib-name">{sibName.safeDisplayName}</span>
                            {hasBidi && <span className="badge badge-danger">BiDi</span>}
                          </div>
                        </td>
                        <td className="cluster-delete-sib-path" dir="ltr">
                          {sibPath.safeDisplayName}
                        </td>
                        <td>
                          <div className="cluster-delete-sib-shared">
                            <span>
                              {sib.shared_file_count} ({formatBytes(sib.shared_bytes)})
                            </span>
                            {sib.same_path_overlap && (
                              <span className="cluster-delete-inline-tag">Same path</span>
                            )}
                          </div>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </div>
        ) : (
          <p className="cluster-delete-empty-note">
            Linked sibling metadata is unavailable for this scope; removing only this torrent's
            links preserves shared paths safely.
          </p>
        )}

        <form
          noValidate
          onSubmit={(e) => void handleSubmit(e)}
          className="lifecycle-form"
          data-testid="cluster-delete-form"
        >
          <fieldset className="cluster-delete-fieldset">
            <legend>Deletion Mode</legend>
            <div className="cluster-decision-grid">
              <label
                className={`cluster-decision-card ${
                  deleteMode === "unlink_torrent_only" ? "is-selected-safe" : ""
                }`}
                htmlFor={unlinkId}
              >
                <input
                  id={unlinkId}
                  className="cluster-decision-radio"
                  name="delete_mode"
                  type="radio"
                  value="unlink_torrent_only"
                  checked={deleteMode === "unlink_torrent_only"}
                  onChange={() => {
                    setDeleteMode("unlink_torrent_only");
                    setConfirmEntire(false);
                    setConfirmError(null);
                  }}
                  data-testid="cluster-delete-mode-unlink"
                />
                <div className="cluster-decision-body">
                  <div className="cluster-decision-head">
                    <span className="cluster-decision-title">Keep Shared Data</span>
                    <span className="cluster-decision-tag is-safe">Recommended</span>
                  </div>
                  <span className="cluster-decision-desc">
                    Remove only this torrent&apos;s links and preserve sibling files on disk.
                  </span>
                  <span className="cluster-decision-impact">
                    Preserves {siblings.length} sibling{siblings.length === 1 ? "" : "s"}
                    {siblings.length > 0 ? ` (${formatBytes(totalSharedBytes)})` : ""}
                  </span>
                </div>
              </label>

              {canDeleteEntireCluster ? (
                <label
                  className={`cluster-decision-card is-danger-option ${
                    deleteMode === "delete_entire_cluster" ? "is-selected-danger" : ""
                  }`}
                  htmlFor={entireId}
                >
                  <input
                    id={entireId}
                    className="cluster-decision-radio"
                    name="delete_mode"
                    type="radio"
                    value="delete_entire_cluster"
                    checked={deleteMode === "delete_entire_cluster"}
                    onChange={() => {
                      setDeleteMode("delete_entire_cluster");
                      setConfirmEntire(false);
                      setConfirmError(null);
                    }}
                    data-testid="cluster-delete-mode-entire"
                  />
                  <div className="cluster-decision-body">
                    <div className="cluster-decision-head">
                      <span className="cluster-decision-title">Force Delete All Siblings</span>
                      <span className="cluster-decision-tag is-danger">Destructive</span>
                    </div>
                    <span className="cluster-decision-desc">
                      Delete shared files across {siblings.length} sibling torrent
                      {siblings.length === 1 ? "" : "s"} and remove all cluster torrents.
                    </span>
                    <span className="cluster-decision-impact">
                      Removes {siblings.length + 1} torrent{siblings.length + 1 === 1 ? "" : "s"}
                      {siblings.length > 0 ? ` (${formatBytes(totalSharedBytes)})` : ""}
                    </span>
                  </div>
                </label>
              ) : (
                <p
                  className="cluster-decision-rbac-card"
                  data-testid="cluster-delete-entire-rbac-note"
                >
                  <strong className="cluster-decision-title">Force Delete All Siblings</strong>
                  <span>
                    Deleting shared files across the entire cluster requires Desktop UI or Admin
                    access.
                  </span>
                </p>
              )}
            </div>
          </fieldset>

          {deleteMode === "delete_entire_cluster" && canDeleteEntireCluster && (
            <div className="cluster-delete-danger-guard">
              <div
                role="status"
                className="cluster-delete-entire-warning"
                data-testid="cluster-delete-entire-warning"
              >
                <strong>Irreversible cluster removal:</strong> This permanently removes this torrent
                plus {siblings.length} linked sibling torrent{siblings.length === 1 ? "" : "s"} and
                deletes all shared files from disk.
              </div>
              <div>
                <label className="cluster-delete-confirm-check" htmlFor={confirmId}>
                  <input
                    ref={confirmCheckboxRef}
                    id={confirmId}
                    name="confirm_delete_entire_cluster"
                    type="checkbox"
                    checked={confirmEntire}
                    aria-invalid={confirmError ? "true" : "false"}
                    aria-describedby={confirmError ? confirmErrId : undefined}
                    onChange={(e) => {
                      setConfirmEntire(e.target.checked);
                      if (e.target.checked && confirmError) {
                        setConfirmError(null);
                      }
                    }}
                    data-testid="cluster-delete-entire-confirm"
                  />
                  <span>
                    I understand this deletes shared files across all {siblings.length + 1} cluster
                    torrents.
                  </span>
                </label>
                {confirmError && (
                  <span
                    id={confirmErrId}
                    className="cluster-delete-confirm-error"
                    data-testid="cluster-delete-confirm-error"
                  >
                    {confirmError}
                  </span>
                )}
              </div>
            </div>
          )}

          {submitError && (
            <div
              role="alert"
              className="cluster-delete-submit-error"
              data-testid="cluster-delete-error"
            >
              {submitError}
            </div>
          )}

          <div className="cluster-delete-actions">
            <span className="cluster-delete-actions-hint">
              {deleteMode === "delete_entire_cluster"
                ? `Removing ${siblings.length + 1} cluster torrents`
                : "Sibling files stay intact on disk"}
            </span>
            <div className="cluster-delete-actions-btns">
              <button
                type="button"
                className="btn-compact"
                autoFocus
                onClick={onClose}
                data-testid="cluster-delete-cancel-btn"
              >
                Cancel
              </button>
              <button
                type="submit"
                className={
                  deleteMode === "delete_entire_cluster"
                    ? "btn-danger btn-compact"
                    : "btn-primary btn-compact"
                }
                disabled={submitting}
                data-testid="cluster-delete-submit-btn"
              >
                {submitting
                  ? "Removing..."
                  : deleteMode === "delete_entire_cluster"
                    ? "Delete Entire Cluster"
                    : "Unlink Only"}
              </button>
            </div>
          </div>
        </form>
      </div>
    </ModalDialog>
  );
};
