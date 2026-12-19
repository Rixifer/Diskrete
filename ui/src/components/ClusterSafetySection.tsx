import React, { useEffect, useState } from "react";
import { revealAndEscapeBidi } from "../security/filenameSafety";
import type { RbacCapabilities } from "../security/rbac";
import type { ControlTransport } from "../transport/ControlTransport";
import type {
  ClusterRelocateResponse,
  TorrentClusterView,
  TorrentView,
} from "../types/api";
import { formatBytes } from "../utils/format";
import { ClusterRelocateModal } from "./ClusterRelocateModal";

export interface ClusterSafetySectionProps {
  torrent: TorrentView;
  transport: ControlTransport;
  capabilities: RbacCapabilities;
  approvedSaveRoots?: string[];
  onApprovedRootAuthorized?: (root: string) => void;
  onRelocated?: (resp: ClusterRelocateResponse) => void;
  onNotify?: (message: string, tone?: "info" | "success" | "warn") => void;
}

const MAX_SHARED_FILES_PREVIEW = 25;

export const ClusterSafetySection: React.FC<ClusterSafetySectionProps> = ({
  torrent,
  transport,
  capabilities,
  approvedSaveRoots = [],
  onApprovedRootAuthorized,
  onRelocated,
  onNotify,
}) => {
  const [cluster, setCluster] = useState<TorrentClusterView | null>(null);
  const [loading, setLoading] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [refreshTick, setRefreshTick] = useState(0);
  const [relocateOpen, setRelocateOpen] = useState(false);

  useEffect(() => {
    setCluster(null);
    setErrorMsg(null);
    setRelocateOpen(false);
  }, [torrent.id]);

  useEffect(() => {
    if (!capabilities.canInspectCluster || !transport.getTorrentCluster) {
      setCluster(null);
      setLoading(false);
      return;
    }
    let cancelled = false;
    setLoading(true);
    setErrorMsg(null);
    transport
      .getTorrentCluster(torrent.id)
      .then((view) => {
        if (!cancelled) {
          setCluster(view);
        }
      })
      .catch((err: unknown) => {
        if (!cancelled) {
          setErrorMsg(err instanceof Error ? err.message : "Failed to inspect cluster");
        }
      })
      .finally(() => {
        if (!cancelled) {
          setLoading(false);
        }
      });
    return () => {
      cancelled = true;
    };
  }, [torrent.id, torrent.save_path, capabilities.canInspectCluster, transport, refreshTick]);

  const sharedFiles = cluster?.shared_files ?? [];
  const visibleSharedFiles = sharedFiles.slice(0, MAX_SHARED_FILES_PREVIEW);

  return (
    <section className="cluster-safety-section kv-row tabular-nums" data-testid="cluster-safety-section">
      <div className="kv-row-head">
        <h3 className="kv-key cluster-section-heading">Linked Cluster Safety</h3>
        <div className="file-entry-actions-left">
          {capabilities.canInspectCluster && transport.getTorrentCluster && (
            <button
              type="button"
              className="btn-xs"
              disabled={loading}
              onClick={() => setRefreshTick((n) => n + 1)}
              data-testid="cluster-refresh-btn"
            >
              {loading ? "Checking..." : "Refresh"}
            </button>
          )}
          {capabilities.canManageAutomation && transport.relocateTorrentCluster && (
            <button
              type="button"
              className="btn-xs cluster-relocate-btn"
              onClick={() => setRelocateOpen(true)}
              data-testid="cluster-relocate-open-btn"
            >
              Relocate Cluster
            </button>
          )}
        </div>
      </div>

      {!capabilities.canInspectCluster ? (
        <p className="muted-text" data-testid="cluster-inspect-rbac-denied">
          Linked-cluster inspection requires Standard Remote, Automation, Desktop UI, or Admin access.
        </p>
      ) : (
        <>
          {errorMsg && (
            <div role="alert" className="error-banner" data-testid="cluster-inspect-error">
              {errorMsg}
            </div>
          )}

          {loading && !cluster && <p className="muted-text">Inspecting linked files...</p>}

          {cluster && (
            <>
              <div className="migration-summary-badges" data-testid="cluster-summary-badges">
                {cluster.linked_siblings.length === 0 ? (
                  <span className="badge badge-safe" data-testid="cluster-standalone-badge">
                    Standalone (0 linked siblings)
                  </span>
                ) : (
                  <>
                    <span className="badge badge-warn" data-testid="cluster-sibling-count-badge">
                      {cluster.linked_siblings.length} linked sibling
                      {cluster.linked_siblings.length === 1 ? "" : "s"}
                    </span>
                    <span className="badge badge-neutral" data-testid="cluster-shared-files-badge">
                      {cluster.shared_files.length} shared file
                      {cluster.shared_files.length === 1 ? "" : "s"}
                    </span>
                    <span className="badge badge-neutral" data-testid="cluster-shared-bytes-badge">
                      {formatBytes(cluster.total_shared_bytes)} shared
                    </span>
                    {cluster.has_same_path_overlap && (
                      <span className="badge badge-danger" data-testid="cluster-same-path-badge">
                        Same-path overlap
                      </span>
                    )}
                  </>
                )}
              </div>

              {!capabilities.canManageAutomation && (
                <p className="muted-text" data-testid="cluster-relocate-rbac-note">
                  Cluster relocation requires Desktop UI or Admin access.
                </p>
              )}

              {cluster.linked_siblings.length > 0 && (
                <ul className="cluster-sibling-list" data-testid="cluster-siblings-list">
                  {cluster.linked_siblings.map((sib) => {
                    const safeName = revealAndEscapeBidi(sib.name);
                    const safePath = revealAndEscapeBidi(sib.save_path);
                    const hasBidi =
                      safeName.bidiMarkers.length > 0 || safePath.bidiMarkers.length > 0;
                    return (
                      <li key={sib.torrent_id} className="cluster-sibling-item">
                        <div className="kv-row-head">
                          <span className="migration-item-name" dir="ltr">
                            #{sib.torrent_id} {safeName.safeDisplayName}{" "}
                            {hasBidi && <span className="badge badge-danger">BiDi</span>}
                          </span>
                          <div className="file-entry-actions-left">
                            <span className="badge badge-neutral">
                              {sib.shared_file_count} file{sib.shared_file_count === 1 ? "" : "s"} ·{" "}
                              {formatBytes(sib.shared_bytes)}
                            </span>
                            {sib.same_path_overlap && (
                              <span
                                className="badge badge-danger"
                                data-testid={`cluster-sibling-overlap-${sib.torrent_id}`}
                              >
                                Same path
                              </span>
                            )}
                          </div>
                        </div>
                        <div className="migration-item-path muted-text" dir="ltr">
                          {safePath.safeDisplayName}
                        </div>
                      </li>
                    );
                  })}
                </ul>
              )}

              {visibleSharedFiles.length > 0 && (
                <ul className="cluster-shared-files-list" data-testid="cluster-shared-files-list">
                  {visibleSharedFiles.map((file) => {
                    const safeRel = revealAndEscapeBidi(file.rel_path);
                    return (
                      <li key={file.rel_path} className="cluster-sibling-item">
                        <div className="kv-row-head">
                          <span className="migration-item-path" dir="ltr">
                            {safeRel.safeDisplayName}{" "}
                            {safeRel.bidiMarkers.length > 0 && (
                              <span className="badge badge-danger">BiDi</span>
                            )}
                          </span>
                          <div className="file-entry-actions-left">
                            <span className="badge badge-neutral">
                              {formatBytes(file.size_bytes)} · {file.link_count} link
                              {file.link_count === 1 ? "" : "s"}
                            </span>
                            {file.same_path_overlap && (
                              <span className="badge badge-danger">Same path</span>
                            )}
                          </div>
                        </div>
                      </li>
                    );
                  })}
                  {sharedFiles.length > visibleSharedFiles.length && (
                    <li className="muted-text">
                      +{sharedFiles.length - visibleSharedFiles.length} more shared file(s)
                    </li>
                  )}
                </ul>
              )}
            </>
          )}
        </>
      )}

      {capabilities.canManageAutomation && transport.relocateTorrentCluster && (
        <ClusterRelocateModal
          open={relocateOpen}
          torrent={torrent}
          cluster={cluster}
          transport={transport}
          capabilities={capabilities}
          approvedSaveRoots={approvedSaveRoots}
          onApprovedRootAuthorized={onApprovedRootAuthorized}
          onRelocated={(resp) => {
            setRefreshTick((n) => n + 1);
            onRelocated?.(resp);
          }}
          onNotify={onNotify}
          onClose={() => setRelocateOpen(false)}
        />
      )}
    </section>
  );
};
