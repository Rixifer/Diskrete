import React from "react";
import { inspectFilenameSafety, revealAndEscapeBidi } from "../security/filenameSafety";
import type { RbacCapabilities } from "../security/rbac";
import type { CompactColumnId, ProgressDisplayMode, UiDensity } from "../state/uiPreferences";
import type { TorrentView } from "../types/api";
import {
  formatProgressPercent,
  formatProgressRatio,
  formatSpeed,
  formatTorrentSize,
  resolveDisplayState,
} from "../utils/format";

export interface TorrentRowProps {
  torrent: TorrentView;
  etaText?: string;
  downloadRateBps?: number;
  uploadRateBps?: number;
  hiddenColumns?: ReadonlySet<CompactColumnId>;
  compactGridTemplate?: string;
  topOffset: number;
  rowHeight: number;
  isSelected: boolean;
  isActionMenuOpen?: boolean;
  openMenuUpward?: boolean;
  onToggleActionMenu?: (id: number | null) => void;
  isMobileLayout: boolean;
  density?: UiDensity;
  progressDisplay?: ProgressDisplayMode;
  capabilities: RbacCapabilities;
  onSelect: (id: number) => void;
  onPause: (id: number) => void;
  onResume: (id: number) => void;
  onRecheck: (id: number) => void;
  onRemove: (id: number, deleteFiles: boolean) => void;
  onNotify?: (message: string, tone?: "info" | "success" | "warn") => void;
}

function renderStateIcon(stateClassName: string): React.ReactNode {
  switch (stateClassName) {
    case "state-downloading":
      return (
        <svg viewBox="0 0 16 16" width="12.5" height="12.5" fill="none" aria-hidden="true">
          <path
            d="M8 2.5v8.2m0 0-3-3m3 3 3-3M3.5 13.2h9"
            stroke="currentColor"
            strokeWidth="1.65"
            strokeLinecap="round"
            strokeLinejoin="round"
          />
        </svg>
      );
    case "state-seeding":
      return (
        <svg viewBox="0 0 16 16" width="12.5" height="12.5" fill="none" aria-hidden="true">
          <path
            d="M8 12.8V4.6m0 0-3 3m3-3 3 3M3.5 2.8h9"
            stroke="currentColor"
            strokeWidth="1.65"
            strokeLinecap="round"
            strokeLinejoin="round"
          />
        </svg>
      );
    case "state-quarantined":
    case "state-error":
      return (
        <svg viewBox="0 0 16 16" width="12.5" height="12.5" fill="none" aria-hidden="true">
          <path
            d="M8 2.2 13 4.3v3.5c0 3-2 5.4-5 6.2-3-.8-5-3.2-5-6.2V4.3L8 2.2Z"
            stroke="currentColor"
            strokeWidth="1.5"
            strokeLinejoin="round"
          />
          <path
            d="M8 5.6v3.1m0 2h.01"
            stroke="currentColor"
            strokeWidth="1.6"
            strokeLinecap="round"
          />
        </svg>
      );
    case "state-select-files":
      return (
        <svg viewBox="0 0 16 16" width="12.5" height="12.5" fill="none" aria-hidden="true">
          <rect x="2.5" y="2.8" width="11" height="10.4" rx="2.2" stroke="currentColor" strokeWidth="1.5" />
          <path
            d="M5.2 6.4h5.6M5.2 9.4h3.8"
            stroke="currentColor"
            strokeWidth="1.5"
            strokeLinecap="round"
          />
        </svg>
      );
    case "state-completed":
      return (
        <svg viewBox="0 0 16 16" width="12.5" height="12.5" fill="none" aria-hidden="true">
          <circle cx="8" cy="8" r="5.6" stroke="currentColor" strokeWidth="1.5" />
          <path
            d="m5.6 8.1 1.6 1.6 3.2-3.4"
            stroke="currentColor"
            strokeWidth="1.55"
            strokeLinecap="round"
            strokeLinejoin="round"
          />
        </svg>
      );
    case "state-paused":
      return (
        <svg viewBox="0 0 16 16" width="12.5" height="12.5" fill="none" aria-hidden="true">
          <path
            d="M6 4.4v7.2M10 4.4v7.2"
            stroke="currentColor"
            strokeWidth="1.8"
            strokeLinecap="round"
          />
        </svg>
      );
    default:
      return (
        <svg viewBox="0 0 16 16" width="12.5" height="12.5" fill="none" aria-hidden="true">
          <circle cx="8" cy="8" r="5.2" stroke="currentColor" strokeWidth="1.5" strokeDasharray="3 2.5" />
        </svg>
      );
  }
}

function progressToneClass(stateClassName: string): string {
  switch (stateClassName) {
    case "state-seeding":
      return "is-seeding";
    case "state-completed":
      return "is-completed";
    case "state-quarantined":
      return "is-quarantined";
    case "state-error":
      return "is-error";
    default:
      return "is-downloading";
  }
}

function TorrentRowInner({
  torrent,
  etaText = "—",
  downloadRateBps = 0,
  uploadRateBps = 0,
  hiddenColumns,
  compactGridTemplate,
  topOffset,
  rowHeight,
  isSelected,
  isActionMenuOpen = false,
  openMenuUpward = false,
  onToggleActionMenu,
  isMobileLayout,
  density = "comfortable",
  progressDisplay = "bar",
  capabilities,
  onSelect,
  onPause,
  onResume,
  onRecheck,
  onRemove,
  onNotify,
}: TorrentRowProps) {
  const safety = inspectFilenameSafety(torrent.name);
  const hasHighRiskFlag = safety.isFlagged;
  const pctText = formatProgressPercent(torrent.progress_ppm);
  const pctWidth = `${Math.max(0, Math.min(100, torrent.progress_ppm / 10_000)).toFixed(1)}%`;
  const displayState = resolveDisplayState(torrent);
  const sizeDisplay = formatTorrentSize(torrent);
  const progressRatioText = formatProgressRatio(torrent);
  const showPendingSizeSub = sizeDisplay.sub === "Pending";
  const isCompactMode = density === "compact" && !isMobileLayout;
  const dlSpeedText = formatSpeed(downloadRateBps);
  const ulSpeedText = formatSpeed(uploadRateBps);

  if (isMobileLayout) {
    return (
      <div
        role="row"
        tabIndex={0}
        data-testid={`torrent-row-${torrent.id}`}
        data-torrent-id={torrent.id}
        aria-selected={isSelected}
        className={`torrent-row is-mobile-card ${isSelected ? "is-selected" : ""}`}
        style={{
          transform: `translateY(${topOffset}px)`,
          height: `${Math.max(40, rowHeight - 8)}px`,
        }}
        onClick={() => onSelect(torrent.id)}
        onKeyDown={(e) => {
          if (e.key === "Enter" || e.key === " ") {
            e.preventDefault();
            onSelect(torrent.id);
          }
        }}
      >
        <div role="gridcell" className="mobile-card-top">
          <div className="torrent-title-line">
            <span className="torrent-name-text" dir="ltr">
              {safety.safeDisplayName}
            </span>
            {hasHighRiskFlag && (
              <span className="badge badge-danger" title={safety.reasons.join("; ")}>
                {safety.hasBidiOverride ? "BIDI" : "RISK"}
              </span>
            )}
          </div>
          <span
            className={`state-pill ${displayState.className}`}
            title={displayState.hint}
          >
            <span className="state-pill-icon">{renderStateIcon(displayState.className)}</span>
            <span>{displayState.label}</span>
          </span>
        </div>

        <div role="gridcell" className="mobile-card-metrics">
          {progressDisplay === "ratio" ? (
            <span className="metric-strong progress-ratio-inline" data-testid="progress-ratio-text">
              {progressRatioText}
            </span>
          ) : (
            <div className="comfortable-progress-wrap">
              <div className="progress-track" aria-hidden="true">
                <div className={`progress-fill ${progressToneClass(displayState.className)}`} style={{ width: pctWidth }} />
              </div>
              <span className="metric-strong">{pctText}</span>
            </div>
          )}
          <span className="metric-cell">{sizeDisplay.primary}</span>
          <span className="metric-cell" title="Estimated time remaining">
            <span className="metric-label">ETA</span>
            <span>{etaText}</span>
          </span>
          <span className="metric-cell">{torrent.connected_peers}/{torrent.known_peers} peers</span>
        </div>

        <div
          role="gridcell"
          className="cell-actions mobile-card-actions"
          onClick={(e) => {
            e.stopPropagation();
          }}
        >
          {capabilities.canControlTorrents && (
            <>
              {torrent.awaiting_file_selection ? (
                <button
                  type="button"
                  className="btn-xs btn-primary btn-action-primary"
                  onClick={() => onSelect(torrent.id)}
                  aria-label={`Select files for ${safety.safeDisplayName}`}
                >
                  Select files
                </button>
              ) : torrent.quarantine_reason ? (
                <button
                  type="button"
                  className="btn-xs btn-action-primary"
                  onClick={() => onSelect(torrent.id)}
                  aria-label={`Review ${safety.safeDisplayName}`}
                >
                  Review
                </button>
              ) : torrent.paused ? (
                <button
                  type="button"
                  className={`btn-xs ${torrent.is_finished && !torrent.is_seeding ? "" : "btn-primary "}btn-action-primary`}
                  onClick={() => onResume(torrent.id)}
                  aria-label={`Resume ${safety.safeDisplayName}`}
                >
                  Resume
                </button>
              ) : (
                <button
                  type="button"
                  className="btn-xs btn-action-primary"
                  onClick={() => onPause(torrent.id)}
                  aria-label={`Pause ${safety.safeDisplayName}`}
                >
                  Pause
                </button>
              )}
            </>
          )}
          {capabilities.canRemoveTorrent && (
            <button
              type="button"
              className="btn-xs btn-danger btn-action-remove"
              onClick={() => onRemove(torrent.id, false)}
              aria-label={`Remove ${safety.safeDisplayName}`}
            >
              Remove
            </button>
          )}
        </div>
      </div>
    );
  }

  if (!isCompactMode) {
    return (
      <div
        role="row"
        tabIndex={0}
        data-testid={`torrent-row-${torrent.id}`}
        data-torrent-id={torrent.id}
        aria-selected={isSelected}
        className={`torrent-row is-comfortable ${isSelected ? "is-selected" : ""}`}
        style={{
          transform: `translateY(${topOffset}px)`,
          height: `${Math.max(40, rowHeight - 8)}px`,
        }}
        onClick={() => onSelect(torrent.id)}
        onKeyDown={(e) => {
          if (e.key === "Enter" || e.key === " ") {
            e.preventDefault();
            onSelect(torrent.id);
          }
        }}
      >
        <div role="gridcell" className="cell-comfortable-main">
          <div className="torrent-title-line">
            <span className="torrent-name-text" dir="ltr">
              {safety.safeDisplayName}
            </span>
            <span
              className={`state-pill ${displayState.className}`}
              title={displayState.hint}
            >
              <span className="state-pill-icon">{renderStateIcon(displayState.className)}</span>
              <span>{displayState.label}</span>
            </span>
            {hasHighRiskFlag && (
              <span className="badge badge-danger" title={safety.reasons.join("; ")}>
                {safety.hasBidiOverride ? "BIDI" : "RISK"}
              </span>
            )}
          </div>

          <div className="comfortable-metrics-line">
            <div className="metric-cell metric-cell-progress">
              {progressDisplay === "ratio" ? (
                <span className="metric-strong progress-ratio-inline" data-testid="progress-ratio-text">
                  {progressRatioText}
                </span>
              ) : (
                <div className="comfortable-progress-wrap">
                  <div className="progress-track" aria-hidden="true">
                    <div className={`progress-fill ${progressToneClass(displayState.className)}`} style={{ width: pctWidth }} />
                  </div>
                  <span className="metric-strong">{pctText}</span>
                </div>
              )}
            </div>
            <span className="metric-cell metric-cell-size" title="Total size">
              {sizeDisplay.primary}
            </span>
            <span className="metric-cell metric-cell-down is-secondary-metric" title="Download speed">
              <span className="metric-arrow" aria-hidden="true">↓</span>
              <span>{dlSpeedText}</span>
            </span>
            <span className="metric-cell metric-cell-up is-upload-metric" title="Upload speed">
              <span className="metric-arrow" aria-hidden="true">↑</span>
              <span>{ulSpeedText}</span>
            </span>
            <span className="metric-cell metric-cell-eta" title="Estimated time remaining">
              <span className="metric-label">ETA</span>
              <span>{etaText}</span>
            </span>
            <span className="metric-cell metric-cell-peers is-tertiary-metric" title="Connected / known peers">
              {torrent.connected_peers}/{torrent.known_peers} peers
            </span>
          </div>
        </div>

        <div
          role="gridcell"
          className="cell-actions"
          onClick={(e) => {
            e.stopPropagation();
          }}
        >
          {capabilities.canControlTorrents && (
            <>
              {torrent.awaiting_file_selection ? (
                <button
                  type="button"
                  className="btn-xs btn-primary btn-action-primary"
                  onClick={() => onSelect(torrent.id)}
                  aria-label={`Select files for ${safety.safeDisplayName}`}
                >
                  Select files
                </button>
              ) : torrent.quarantine_reason ? (
                <button
                  type="button"
                  className="btn-xs btn-action-primary"
                  onClick={() => onSelect(torrent.id)}
                  aria-label={`Review ${safety.safeDisplayName}`}
                >
                  Review
                </button>
              ) : torrent.paused ? (
                <button
                  type="button"
                  className={`btn-xs ${torrent.is_finished && !torrent.is_seeding ? "" : "btn-primary "}btn-action-primary`}
                  onClick={() => onResume(torrent.id)}
                  aria-label={`Resume ${safety.safeDisplayName}`}
                >
                  Resume
                </button>
              ) : (
                <button
                  type="button"
                  className="btn-xs btn-action-primary"
                  onClick={() => onPause(torrent.id)}
                  aria-label={`Pause ${safety.safeDisplayName}`}
                >
                  Pause
                </button>
              )}
            </>
          )}
          {capabilities.canRemoveTorrent && (
            <button
              type="button"
              className="btn-xs btn-danger btn-action-remove"
              onClick={() => onRemove(torrent.id, false)}
              aria-label={`Remove ${safety.safeDisplayName}`}
            >
              Remove
            </button>
          )}
        </div>
      </div>
    );
  }

  const showCol = (col: CompactColumnId) => !hiddenColumns?.has(col);

  return (
    <div
      role="row"
      tabIndex={0}
      data-testid={`torrent-row-${torrent.id}`}
      data-torrent-id={torrent.id}
      aria-selected={isSelected}
      className={`torrent-row ${isSelected ? "is-selected" : ""} ${isActionMenuOpen ? "has-open-menu" : ""}`}
      style={{
        transform: `translateY(${topOffset}px)`,
        height: `${rowHeight}px`,
        ...(compactGridTemplate ? { gridTemplateColumns: compactGridTemplate } : undefined),
      }}
      onClick={() => onSelect(torrent.id)}
      onKeyDown={(e) => {
        if (e.key === "Enter" || e.key === " ") {
          e.preventDefault();
          onSelect(torrent.id);
        }
      }}
    >
      <div role="gridcell" className="cell-name col-name">
        <div className="torrent-title-line">
          <span className="torrent-name-text" dir="ltr">
            {safety.safeDisplayName}
          </span>
          {hasHighRiskFlag && (
            <span className="badge badge-danger" title={safety.reasons.join("; ")}>
              {safety.hasBidiOverride ? "BIDI" : "RISK"}
            </span>
          )}
        </div>
      </div>

      {showCol("tracker") && (
        <div
          role="gridcell"
          className="cell-tracker col-tracker"
          title={
            torrent.is_private
              ? "Private tracker: DHT and peer exchange disabled"
              : "Public torrent: DHT and peer exchange enabled"
          }
        >
          <span
            className={`tracker-privacy-indicator ${torrent.is_private ? "is-private" : "is-public"}`}
            aria-label={torrent.is_private ? "Private tracker" : "Public torrent"}
          >
            <svg viewBox="0 0 24 24" width="12.5" height="12.5" fill="none" aria-hidden="true">
              {torrent.is_private ? (
                <path
                  d="M7 11V7a5 5 0 0 1 10 0v4m-9 0h8a2 2 0 0 1 2 2v6a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2v-6a2 2 0 0 1 2-2Z"
                  stroke="currentColor"
                  strokeWidth="2"
                  strokeLinecap="round"
                  strokeLinejoin="round"
                />
              ) : (
                <>
                  <circle cx="12" cy="12" r="9" stroke="currentColor" strokeWidth="1.9" />
                  <path
                    d="M3.6 9h16.8M3.6 15h16.8M12 3a13.5 13.5 0 0 1 0 18M12 3a13.5 13.5 0 0 0 0 18"
                    stroke="currentColor"
                    strokeWidth="1.65"
                    strokeLinecap="round"
                  />
                </>
              )}
            </svg>
            <span>{torrent.is_private ? "Private" : "Public"}</span>
          </span>
        </div>
      )}

      {showCol("state") && (
        <div role="gridcell" className="cell-state col-state">
          <span
            className={`state-pill ${displayState.className}`}
            title={displayState.hint}
          >
            <span className="state-pill-icon">{renderStateIcon(displayState.className)}</span>
            <span>{displayState.label}</span>
          </span>
        </div>
      )}

      {showCol("progress") &&
        (progressDisplay === "ratio" ? (
          <div role="gridcell" className="cell-progress col-progress is-ratio">
            <span className="progress-ratio-primary" data-testid="progress-ratio-text">
              {progressRatioText}
            </span>
            {progressRatioText !== "Pending" && <span className="cell-sub-muted">{pctText}</span>}
          </div>
        ) : (
          <div role="gridcell" className="cell-progress col-progress is-bar">
            <div className="progress-track" aria-hidden="true">
              <div className={`progress-fill ${progressToneClass(displayState.className)}`} style={{ width: pctWidth }} />
            </div>
            <span className="progress-pct-inline">{pctText}</span>
          </div>
        ))}

      {showCol("size") && (
        <div role="gridcell" className="cell-size col-size">
          <span>{sizeDisplay.primary}</span>
          {showPendingSizeSub && <span className="cell-sub-muted">{sizeDisplay.sub}</span>}
        </div>
      )}

      {showCol("speed") && (
        <div role="gridcell" className="cell-speed col-speed">
          {downloadRateBps > 0 && uploadRateBps > 0 ? (
            <>
              <span title="Download speed">↓ {dlSpeedText}</span>
              <span className="cell-sub-muted" title="Upload speed">↑ {ulSpeedText}</span>
            </>
          ) : downloadRateBps > 0 ? (
            <span title="Download speed">↓ {dlSpeedText}</span>
          ) : uploadRateBps > 0 ? (
            <span className="cell-sub-muted" title="Upload speed">↑ {ulSpeedText}</span>
          ) : (
            <span className="cell-sub-muted" title="Idle">—</span>
          )}
        </div>
      )}

      {showCol("eta") && (
        <div
          role="gridcell"
          className="cell-eta col-eta"
          title="Estimated time remaining"
        >
          <span>{etaText}</span>
        </div>
      )}

      {showCol("peers") && (
        <div role="gridcell" className="cell-peers col-peers">
          <span>
            {torrent.connected_peers}/{torrent.known_peers}
          </span>
          {torrent.banned_peers > 0 && (
            <span className="mono-warn" title="Peers blocked for corrupt data">
              {torrent.banned_peers} ban
            </span>
          )}
        </div>
      )}

      {showCol("actions") && (
        <div
          role="gridcell"
          className="cell-actions col-actions"
          onClick={(e) => {
            e.stopPropagation();
          }}
        >
          {capabilities.canControlTorrents && (
            <>
              {torrent.awaiting_file_selection ? (
                <button
                  type="button"
                  className="btn-xs btn-primary btn-action-primary"
                  onClick={() => onSelect(torrent.id)}
                  aria-label={`Select files for ${safety.safeDisplayName}`}
                >
                  Select files
                </button>
              ) : torrent.quarantine_reason ? (
                <button
                  type="button"
                  className="btn-xs btn-action-primary"
                  onClick={() => onSelect(torrent.id)}
                  aria-label={`Review ${safety.safeDisplayName}`}
                >
                  Review
                </button>
              ) : torrent.paused ? (
                <button
                  type="button"
                  className={`btn-xs ${torrent.is_finished && !torrent.is_seeding ? "" : "btn-primary "}btn-action-primary`}
                  onClick={() => onResume(torrent.id)}
                  aria-label={`Resume ${safety.safeDisplayName}`}
                >
                  Resume
                </button>
              ) : (
                <button
                  type="button"
                  className="btn-xs btn-action-primary"
                  onClick={() => onPause(torrent.id)}
                  aria-label={`Pause ${safety.safeDisplayName}`}
                >
                  Pause
                </button>
              )}
            </>
          )}
          {(capabilities.canControlTorrents || capabilities.canRemoveTorrent) && (
            <div className="row-actions-menu-wrap">
              <button
                type="button"
                className="btn-xs btn-action-more"
                aria-haspopup="menu"
                aria-expanded={isActionMenuOpen}
                aria-label={`More actions for ${safety.safeDisplayName}`}
                data-testid={`row-actions-menu-btn-${torrent.id}`}
                onClick={() =>
                  onToggleActionMenu?.(isActionMenuOpen ? null : torrent.id)
                }
              >
                ⋯
              </button>
              {isActionMenuOpen && (
                <div
                  role="menu"
                  aria-label={`Actions for ${safety.safeDisplayName}`}
                  className={`row-actions-menu ${openMenuUpward ? "is-upward" : ""}`}
                  data-testid={`row-actions-menu-${torrent.id}`}
                >
                  {capabilities.canControlTorrents && (
                    <button
                      type="button"
                      role="menuitem"
                      className="row-actions-item"
                      onClick={() => {
                        onToggleActionMenu?.(null);
                        onRecheck(torrent.id);
                      }}
                    >
                      Recheck Pieces
                    </button>
                  )}
                  <button
                    type="button"
                    role="menuitem"
                    className="row-actions-item"
                    onClick={() => {
                      onToggleActionMenu?.(null);
                      onSelect(torrent.id);
                    }}
                  >
                    Inspect Details
                  </button>
                  <button
                    type="button"
                    role="menuitem"
                    className="row-actions-item"
                    onClick={() => {
                      onToggleActionMenu?.(null);
                      if (typeof navigator !== "undefined" && navigator.clipboard?.writeText) {
                        void navigator.clipboard.writeText(torrent.info_hash_v1);
                      }
                      onNotify?.("Info hash copied to clipboard", "success");
                    }}
                  >
                    Copy Info Hash
                  </button>
                  <button
                    type="button"
                    role="menuitem"
                    className="row-actions-item"
                    onClick={() => {
                      onToggleActionMenu?.(null);
                      const bridge =
                        typeof window !== "undefined" ? window.__BT_DESKTOP_BRIDGE__ : undefined;
                      const safeSavePath = revealAndEscapeBidi(torrent.save_path).safeDisplayName;
                      if (bridge?.revealPath) {
                        void bridge.revealPath(torrent.save_path).then(
                          () => onNotify?.(`Opened ${safeSavePath}`, "info"),
                          (err: unknown) => {
                            const msg = err instanceof Error ? err.message : String(err);
                            onNotify?.(`Could not open folder: ${msg}`, "warn");
                          },
                        );
                      } else {
                        if (typeof navigator !== "undefined" && navigator.clipboard?.writeText) {
                          void navigator.clipboard.writeText(torrent.save_path);
                        }
                        onNotify?.(`Folder path copied: ${safeSavePath}`, "info");
                      }
                    }}
                  >
                    {typeof window !== "undefined" && window.__BT_DESKTOP_BRIDGE__?.revealPath
                      ? "Show in Folder"
                      : "Copy Save Folder"}
                  </button>
                  {capabilities.canRemoveTorrent && (
                    <div className="row-actions-divider" role="separator" />
                  )}
                  {capabilities.canRemoveTorrent && (
                    <button
                      type="button"
                      role="menuitem"
                      className="row-actions-item is-danger"
                      onClick={() => {
                        onToggleActionMenu?.(null);
                        onRemove(torrent.id, false);
                      }}
                    >
                      Remove from List
                    </button>
                  )}
                  {capabilities.canRemoveTorrent && capabilities.canDeleteFiles && (
                    <button
                      type="button"
                      role="menuitem"
                      className="row-actions-item is-danger"
                      onClick={() => {
                        onToggleActionMenu?.(null);
                        onRemove(torrent.id, true);
                      }}
                    >
                      Remove + Delete Files
                    </button>
                  )}
                </div>
              )}
            </div>
          )}
        </div>
      )}
    </div>
  );
}

export const TorrentRow = React.memo(TorrentRowInner);
