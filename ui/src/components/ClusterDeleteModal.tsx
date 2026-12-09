import React, { useEffect, useId, useRef, useState } from "react";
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
      cardClassName="modal-card modal-wide"
      cardTestId="cluster-delete-modal"
    >
      <div className="modal-header">
        <div>
          <h1 id={titleId} className="modal-title">
            Linked Cluster Files Detected
          </h1>
          <p className="muted-text" dir="ltr">
            <strong>{safeTargetName.safeDisplayName}</strong> shares local files with{" "}
            {siblings.length > 0 ? siblings.length : "linked"} sibling torrent
            {siblings.length === 1 ? "" : "s"}. Choose how to handle shared files.
          </p>
        </div>
        <button
          type="button"
          className="btn-xs btn-ghost"
          onClick={onClose}
          aria-label="Close Cluster Delete Confirmation"
        >
          ✕
        </button>
      </div>

      <div className="modal-body">
        {target.fromConflict && (
          <div role="status" className="warn-banner" data-testid="cluster-delete-conflict-banner">
            Server blocked blind file deletion (<code>linked_cluster_conflict</code>) to protect
            linked sibling torrents.
          </div>
        )}

        {loadingSiblings ? (
          <p className="muted-text">Loading linked sibling torrents...</p>
        ) : siblings.length > 0 ? (
          <div className="migration-preview-table-wrap" data-testid="cluster-delete-siblings">
            <table className="migration-preview-table">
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
                        <span className="migration-item-name">
                          #{sib.torrent_id} {sibName.safeDisplayName}
                        </span>{" "}
                        {hasBidi && <span className="badge badge-danger">BiDi</span>}
                      </td>
                      <td className="migration-item-path" dir="ltr">
                        {sibPath.safeDisplayName}
                      </td>
                      <td>
                        <span>
                          {sib.shared_file_count} ({formatBytes(sib.shared_bytes)})
                        </span>{" "}
                        {sib.same_path_overlap && (
                          <span className="badge badge-danger">Same path</span>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        ) : (
          <p className="muted-text">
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
          <fieldset className="create-format-fieldset">
            <legend>Deletion Mode</legend>
            <div className="lifecycle-form">
              <label className="inline-check" htmlFor={unlinkId}>
                <input
                  id={unlinkId}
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
                <span>
                  Remove only this torrent&apos;s links — preserve sibling files (Recommended)
                </span>
              </label>

              {canDeleteEntireCluster ? (
                <label className="inline-check" htmlFor={entireId}>
                  <input
                    id={entireId}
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
                  <span>
                    Delete shared files across {siblings.length} sibling torrent
                    {siblings.length === 1 ? "" : "s"} (and remove all cluster torrents)
                  </span>
                </label>
              ) : (
                <p className="muted-text" data-testid="cluster-delete-entire-rbac-note">
                  Deleting shared files across the entire cluster requires Desktop UI or Admin access.
                </p>
              )}
            </div>
          </fieldset>

          {deleteMode === "delete_entire_cluster" && canDeleteEntireCluster && (
            <>
              <div role="status" className="warn-banner" data-testid="cluster-delete-entire-warning">
                This permanently removes this torrent plus {siblings.length} linked sibling torrent
                {siblings.length === 1 ? "" : "s"} and deletes all shared files from disk.
              </div>
              <div className="field-label">
                <label className="inline-check" htmlFor={confirmId}>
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
                    className="field-error"
                    data-testid="cluster-delete-confirm-error"
                  >
                    {confirmError}
                  </span>
                )}
              </div>
            </>
          )}

          {submitError && (
            <div role="alert" className="error-banner" data-testid="cluster-delete-error">
              {submitError}
            </div>
          )}

          <div className="lifecycle-actions-row">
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
        </form>
      </div>
    </ModalDialog>
  );
};
