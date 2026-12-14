import React, { useCallback, useEffect, useMemo, useRef, useState } from "react";
import type { RbacCapabilities } from "../security/rbac";
import {
  DEFAULT_COMPACT_COLUMN_WIDTHS,
  DEFAULT_HIDDEN_COMPACT_COLUMNS,
  type CompactColumnId,
  type ProgressDisplayMode,
  type UiDensity,
} from "../state/uiPreferences";
import type { TorrentFilter, TorrentSortField, TorrentView } from "../types/api";
import { formatSpeed, formatTorrentEta } from "../utils/format";
import { TorrentRow } from "./TorrentRow";

export const CARD_ROW_GAP = 8;
export const DESKTOP_ROW_HEIGHT = 86;
export const COMPACT_ROW_HEIGHT = 46;
export const MOBILE_ROW_HEIGHT = 142;
export const GROUP_HEADER_HEIGHT = 32;
export const GROUP_TOP_GAP = 6;
export const DEFAULT_VIEWPORT_HEIGHT = 560;
export const VIRTUAL_OVERSCAN = 4;
export const MAX_RENDERED_ROWS = 40;

type QueueGroupId = "active" | "attention" | "completed";

const GROUP_ORDER: QueueGroupId[] = ["active", "attention", "completed"];

const GROUP_LABELS: Record<QueueGroupId, string> = {
  active: "Active",
  attention: "Needs attention",
  completed: "Completed",
};

function classifyTorrentGroup(t: TorrentView): QueueGroupId {
  if (t.quarantine_reason || t.awaiting_file_selection) {
    return "attention";
  }
  if (t.is_finished && !t.is_seeding) {
    return "completed";
  }
  return "active";
}

export function orderTorrentsForDisplay(
  torrents: TorrentView[],
  grouped: boolean,
): TorrentView[] {
  if (!grouped || torrents.length === 0) {
    return torrents;
  }
  const buckets: Record<QueueGroupId, TorrentView[]> = {
    active: [],
    attention: [],
    completed: [],
  };
  for (const t of torrents) {
    buckets[classifyTorrentGroup(t)].push(t);
  }
  return [...buckets.active, ...buckets.attention, ...buckets.completed];
}

type DisplayItem =
  | {
      kind: "group";
      groupId: QueueGroupId;
      title: string;
      count: number;
      meta: string;
      collapsed: boolean;
      topOffset: number;
      height: number;
    }
  | {
      kind: "row";
      torrent: TorrentView;
      rowIndex: number;
      topOffset: number;
      height: number;
    };

interface CompactColumnMeta {
  id: CompactColumnId;
  label: string;
  minWidth: number;
  resizable: boolean;
  align?: "left" | "center" | "right";
}

const COMPACT_COLUMNS: CompactColumnMeta[] = [
  { id: "name", label: "Name", minWidth: 176, resizable: true, align: "left" },
  { id: "tracker", label: "Tracker", minWidth: 74, resizable: true, align: "left" },
  { id: "state", label: "State", minWidth: 92, resizable: true, align: "left" },
  { id: "progress", label: "Progress", minWidth: 104, resizable: true, align: "left" },
  { id: "size", label: "Size", minWidth: 72, resizable: true, align: "center" },
  { id: "speed", label: "Speed", minWidth: 78, resizable: true, align: "left" },
  { id: "eta", label: "ETA", minWidth: 56, resizable: true, align: "left" },
  { id: "peers", label: "Peers", minWidth: 52, resizable: true, align: "left" },
  { id: "actions", label: "Actions", minWidth: 126, resizable: false, align: "center" },
];

const AUTO_HIDE_PRIORITY: CompactColumnId[] = ["tracker", "peers", "eta", "size", "speed"];

export interface TorrentTableProps {
  torrents: TorrentView[];
  totalCount: number;
  downloadRatesById?: ReadonlyMap<number, number>;
  uploadRatesById?: ReadonlyMap<number, number>;
  selectedTorrentId: number | null;
  filter: TorrentFilter;
  search: string;
  sort: TorrentSortField;
  desc: boolean;
  serverPaged: boolean;
  offset: number;
  limit: number;
  serverTotalMatching?: number;
  capabilities: RbacCapabilities;
  defaultViewportHeight?: number;
  isMobileLayout?: boolean;
  hidePrimaryToolbar?: boolean;
  density?: UiDensity;
  progressDisplay?: ProgressDisplayMode;
  compactColumnWidths?: Partial<Record<CompactColumnId, number>>;
  hiddenCompactColumns?: CompactColumnId[];
  onUpdateColumnWidth?: (col: CompactColumnId, widthPx: number) => void;
  onToggleColumnVisibility?: (col: CompactColumnId) => void;
  onResetColumns?: () => void;
  onFilterChange: (f: TorrentFilter) => void;
  onSearchChange: (s: string) => void;
  onSortChange: (s: TorrentSortField) => void;
  onDescToggle: () => void;
  onServerPagedToggle: (enabled: boolean) => void;
  onOffsetChange: (nextOffset: number) => void;
  onSelectTorrent: (id: number) => void;
  onPauseTorrent: (id: number) => void;
  onResumeTorrent: (id: number) => void;
  onRecheckTorrent: (id: number) => void;
  onRemoveTorrent: (id: number, deleteFiles: boolean) => void;
  onNotify?: (message: string, tone?: "info" | "success" | "warn") => void;
  onOpenAddTorrent?: () => void;
  onOpenCreateTorrent?: () => void;
  onOpenTrackerManager?: () => void;
  altSpeedActive?: boolean;
  onToggleAltSpeed?: () => void;
  ledgerTitle?: string;
  footerSummary?: string;
}

const FILTERS: Array<{ value: TorrentFilter; label: string }> = [
  { value: "all", label: "All" },
  { value: "active", label: "Active" },
  { value: "downloading", label: "Downloading" },
  { value: "seeding", label: "Seeding" },
  { value: "paused", label: "Paused" },
  { value: "completed", label: "Completed" },
];

const SORT_FIELDS: Array<{ value: TorrentSortField; label: string }> = [
  { value: "id", label: "Added" },
  { value: "name", label: "Name" },
  { value: "size", label: "Size" },
  { value: "progress", label: "Progress" },
  { value: "left_bytes", label: "Remaining" },
  { value: "downloaded", label: "Downloaded" },
  { value: "uploaded", label: "Uploaded" },
  { value: "peers", label: "Peers" },
];

export const TorrentTable: React.FC<TorrentTableProps> = ({
  torrents,
  totalCount,
  downloadRatesById,
  uploadRatesById,
  selectedTorrentId,
  filter,
  search,
  sort,
  desc,
  serverPaged,
  offset,
  limit,
  serverTotalMatching,
  capabilities,
  defaultViewportHeight = DEFAULT_VIEWPORT_HEIGHT,
  isMobileLayout = false,
  hidePrimaryToolbar = false,
  density = "comfortable",
  progressDisplay = "bar",
  compactColumnWidths,
  hiddenCompactColumns,
  onUpdateColumnWidth,
  onToggleColumnVisibility,
  onResetColumns,
  onFilterChange,
  onSearchChange,
  onSortChange,
  onDescToggle,
  onServerPagedToggle,
  onOffsetChange,
  onSelectTorrent,
  onPauseTorrent,
  onResumeTorrent,
  onRecheckTorrent,
  onRemoveTorrent,
  onNotify,
  onOpenAddTorrent,
  onOpenCreateTorrent,
  onOpenTrackerManager,
  altSpeedActive = false,
  onToggleAltSpeed,
  ledgerTitle,
  footerSummary,
}) => {
  const panelRef = useRef<HTMLElement | null>(null);
  const scrollWrapRef = useRef<HTMLDivElement | null>(null);
  const viewportRef = useRef<HTMLDivElement | null>(null);
  const sortMenuRef = useRef<HTMLDivElement | null>(null);
  const sortPickerBtnRef = useRef<HTMLButtonElement | null>(null);
  const sortPopoverRef = useRef<HTMLDivElement | null>(null);
  const columnsMenuRef = useRef<HTMLDivElement | null>(null);
  const columnsPickerBtnRef = useRef<HTMLButtonElement | null>(null);
  const [scrollTop, setScrollTop] = useState(0);
  const [viewportHeight, setViewportHeight] = useState(defaultViewportHeight);
  const [panelWidth, setPanelWidth] = useState(1000);
  const [sortMenuOpen, setSortMenuOpen] = useState(false);
  const [columnsMenuOpen, setColumnsMenuOpen] = useState(false);
  const [openMenuTorrentId, setOpenMenuTorrentId] = useState<number | null>(null);
  const [collapsedGroups, setCollapsedGroups] = useState<ReadonlySet<QueueGroupId>>(() => new Set());
  const scrolledForIdRef = useRef<number | null>(null);
  const colResizeCleanupRef = useRef<(() => void) | null>(null);

  useEffect(() => {
    return () => {
      colResizeCleanupRef.current?.();
      colResizeCleanupRef.current = null;
    };
  }, []);

  const toggleGroup = useCallback((groupId: QueueGroupId) => {
    setCollapsedGroups((prev) => {
      const next = new Set(prev);
      if (next.has(groupId)) {
        next.delete(groupId);
      } else {
        next.add(groupId);
      }
      return next;
    });
  }, []);

  const rowHeight = isMobileLayout
    ? MOBILE_ROW_HEIGHT
    : density === "compact"
      ? COMPACT_ROW_HEIGHT
      : DESKTOP_ROW_HEIGHT;

  useEffect(() => {
    const vpEl = viewportRef.current;
    const panelEl = panelRef.current;
    const scrollEl = scrollWrapRef.current;
    const measurePanelWidth = () => {
      if (scrollEl && scrollEl.clientWidth > 0) {
        setPanelWidth(scrollEl.clientWidth);
      } else if (panelEl && panelEl.clientWidth > 0) {
        // Subtract panel horizontal padding (18px left + 22px right) so compact grid fits cleanly.
        setPanelWidth(Math.max(0, panelEl.clientWidth - 40));
      }
    };
    if (vpEl && vpEl.clientHeight > 0) {
      setViewportHeight(vpEl.clientHeight);
    }
    measurePanelWidth();
    if (typeof ResizeObserver === "undefined") {
      return;
    }
    const observer = new ResizeObserver(() => {
      if (vpEl && vpEl.clientHeight > 0) {
        setViewportHeight(vpEl.clientHeight);
      }
      measurePanelWidth();
    });
    if (vpEl) observer.observe(vpEl);
    if (scrollEl) observer.observe(scrollEl);
    if (panelEl) observer.observe(panelEl);
    return () => observer.disconnect();
  }, [density, isMobileLayout]);

  useEffect(() => {
    if (!columnsMenuOpen && !sortMenuOpen) return;
    const onPointerDown = (e: PointerEvent) => {
      const target = e.target as Node;
      if (columnsMenuOpen && columnsMenuRef.current && !columnsMenuRef.current.contains(target)) {
        setColumnsMenuOpen(false);
      }
      if (sortMenuOpen && sortMenuRef.current && !sortMenuRef.current.contains(target)) {
        setSortMenuOpen(false);
      }
    };
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        const wasColumns = columnsMenuOpen;
        const wasSort = sortMenuOpen;
        setColumnsMenuOpen(false);
        setSortMenuOpen(false);
        if (wasSort) {
          sortPickerBtnRef.current?.focus();
        } else if (wasColumns) {
          columnsPickerBtnRef.current?.focus();
        }
      }
    };
    document.addEventListener("pointerdown", onPointerDown);
    document.addEventListener("keydown", onKeyDown);
    return () => {
      document.removeEventListener("pointerdown", onPointerDown);
      document.removeEventListener("keydown", onKeyDown);
    };
  }, [columnsMenuOpen, sortMenuOpen]);

  useEffect(() => {
    if (openMenuTorrentId === null) return;
    const onPointerDown = (e: PointerEvent) => {
      const target = e.target instanceof Element ? e.target : null;
      if (target?.closest(".row-actions-menu-wrap")) {
        return;
      }
      setOpenMenuTorrentId(null);
    };
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") setOpenMenuTorrentId(null);
    };
    document.addEventListener("pointerdown", onPointerDown);
    document.addEventListener("keydown", onKeyDown);
    return () => {
      document.removeEventListener("pointerdown", onPointerDown);
      document.removeEventListener("keydown", onKeyDown);
    };
  }, [openMenuTorrentId]);

  const handleScroll = useCallback((e: React.UIEvent<HTMLDivElement>) => {
    const nextTop = e.currentTarget.scrollTop;
    setScrollTop(nextTop);
    setOpenMenuTorrentId((cur) => (cur !== null ? null : cur));
  }, []);

  const isGroupedCompact =
    !isMobileLayout && density === "compact" && filter === "all" && !serverPaged && torrents.length > 0;

  const { displayItems, totalHeight } = useMemo(() => {
    if (!isGroupedCompact) {
      const items: DisplayItem[] = torrents.map((torrent, idx) => ({
        kind: "row",
        torrent,
        rowIndex: idx,
        topOffset: idx * rowHeight,
        height: rowHeight,
      }));
      return { displayItems: items, totalHeight: torrents.length * rowHeight };
    }

    const buckets: Record<QueueGroupId, TorrentView[]> = {
      active: [],
      attention: [],
      completed: [],
    };
    for (const t of torrents) {
      buckets[classifyTorrentGroup(t)].push(t);
    }

    const items: DisplayItem[] = [];
    let cursorY = 6;
    let renderedGroupIdx = 0;

    for (const groupId of GROUP_ORDER) {
      const groupRows = buckets[groupId];
      if (groupRows.length === 0) continue;

      if (renderedGroupIdx > 0) {
        cursorY += GROUP_TOP_GAP;
      }

      let meta = "";
      if (groupId === "active") {
        let sumDl = 0;
        let sumUl = 0;
        for (const t of groupRows) {
          sumDl += downloadRatesById?.get(t.id) ?? t.download_rate_bps ?? 0;
          sumUl += uploadRatesById?.get(t.id) ?? t.upload_rate_bps ?? 0;
        }
        meta =
          sumDl > 0 || sumUl > 0
            ? `↓ ${formatSpeed(sumDl)} · ↑ ${formatSpeed(sumUl)}`
            : "No active transfer";
      } else if (groupId === "attention") {
        const hasSelect = groupRows.some((t) => Boolean(t.awaiting_file_selection));
        const hasQuarantine = groupRows.some((t) => Boolean(t.quarantine_reason));
        meta =
          hasSelect && hasQuarantine
            ? "File selection and quarantine review"
            : hasSelect
              ? "File selection required"
              : hasQuarantine
                ? "Quarantine review required"
                : "Action required";
      } else {
        meta = "Finished transfers";
      }

      const collapsed = collapsedGroups.has(groupId);
      items.push({
        kind: "group",
        groupId,
        title: GROUP_LABELS[groupId],
        count: groupRows.length,
        meta,
        collapsed,
        topOffset: cursorY,
        height: GROUP_HEADER_HEIGHT,
      });
      cursorY += GROUP_HEADER_HEIGHT;

      if (!collapsed) {
        for (const rowTorrent of groupRows) {
          items.push({
            kind: "row",
            torrent: rowTorrent,
            rowIndex: items.length,
            topOffset: cursorY,
            height: rowHeight,
          });
          cursorY += rowHeight;
        }
      }
      renderedGroupIdx += 1;
    }

    return { displayItems: items, totalHeight: cursorY + 8 };
  }, [isGroupedCompact, torrents, rowHeight, collapsedGroups, downloadRatesById, uploadRatesById]);

  useEffect(() => {
    if (selectedTorrentId === null) {
      scrolledForIdRef.current = null;
      return;
    }
    if (scrolledForIdRef.current === selectedTorrentId) return;
    const vp = viewportRef.current;
    if (!vp || vp.clientHeight <= 0) return;
    const target = displayItems.find(
      (item): item is Extract<DisplayItem, { kind: "row" }> =>
        item.kind === "row" && item.torrent.id === selectedTorrentId,
    );
    if (!target) return;
    scrolledForIdRef.current = selectedTorrentId;
    const headerPad = !isMobileLayout && density === "compact" ? 32 : 0;
    const rowTop = target.topOffset;
    const rowBottom = target.topOffset + target.height;
    const viewTop = vp.scrollTop;
    const viewBottom = vp.scrollTop + vp.clientHeight - headerPad;
    if (rowTop < viewTop) {
      vp.scrollTop = Math.max(0, rowTop - 4);
    } else if (rowBottom > viewBottom) {
      vp.scrollTop = Math.max(0, rowBottom - (vp.clientHeight - headerPad) + 4);
    }
  }, [selectedTorrentId, displayItems, isMobileLayout, density]);

  const { visibleItems, visibleRowCount } = useMemo(() => {
    const count = displayItems.length;
    if (count === 0) {
      return { visibleItems: [] as DisplayItem[], visibleRowCount: 0 };
    }
    const effectiveH = viewportHeight > 0 ? viewportHeight : defaultViewportHeight;
    const overscanPx = VIRTUAL_OVERSCAN * rowHeight;
    const viewTop = Math.max(0, scrollTop - overscanPx);
    const viewBottom = scrollTop + effectiveH + overscanPx;

    let lo = 0;
    let hi = count - 1;
    let firstIdx = count;
    while (lo <= hi) {
      const mid = (lo + hi) >> 1;
      const item = displayItems[mid];
      if (!item) break;
      if (item.topOffset + item.height >= viewTop) {
        firstIdx = mid;
        hi = mid - 1;
      } else {
        lo = mid + 1;
      }
    }

    const slice: DisplayItem[] = [];
    let rowCount = 0;
    for (let i = firstIdx; i < count; i++) {
      const item = displayItems[i];
      if (!item) continue;
      if (item.topOffset > viewBottom) break;
      if (item.kind === "row") {
        if (rowCount >= MAX_RENDERED_ROWS) break;
        rowCount += 1;
      }
      slice.push(item);
    }
    return { visibleItems: slice, visibleRowCount: rowCount };
  }, [displayItems, rowHeight, viewportHeight, defaultViewportHeight, scrollTop]);

  const matchingCount =
    serverPaged && serverTotalMatching !== undefined ? serverTotalMatching : torrents.length;

  const hasCustomWidths = Boolean(compactColumnWidths && Object.keys(compactColumnWidths).length > 0);

  const userHiddenColumns = useMemo(
    () => new Set<CompactColumnId>(hiddenCompactColumns ?? DEFAULT_HIDDEN_COMPACT_COLUMNS),
    [hiddenCompactColumns],
  );

  const effectiveHiddenColumns = useMemo(() => {
    const hidden = new Set<CompactColumnId>(userHiddenColumns);
    if (!hasCustomWidths && panelWidth > 0) {
      const computeNeededWidth = (excluded: Set<CompactColumnId>) => {
        const active = COMPACT_COLUMNS.filter((c) => !excluded.has(c.id));
        // Reserve 20px row horizontal padding + 14px vertical scrollbar gutter.
        let total = 34 + Math.max(0, active.length - 1) * 8;
        for (const col of active) {
          total += col.id === "name" ? col.minWidth : DEFAULT_COMPACT_COLUMN_WIDTHS[col.id];
        }
        return total;
      };
      // First hide priority columns not explicitly requested by the user.
      for (const candidate of AUTO_HIDE_PRIORITY) {
        if (computeNeededWidth(hidden) <= panelWidth) break;
        if (hiddenCompactColumns !== undefined && !hidden.has(candidate)) continue;
        hidden.add(candidate);
      }
      // If still overflowing narrower viewports (e.g. Inspector open), hide remaining priority columns.
      for (const candidate of AUTO_HIDE_PRIORITY) {
        if (computeNeededWidth(hidden) <= panelWidth) break;
        hidden.add(candidate);
      }
    }
    return hidden;
  }, [userHiddenColumns, hiddenCompactColumns, hasCustomWidths, panelWidth]);

  const visibleCompactColumns = useMemo(
    () => COMPACT_COLUMNS.filter((c) => !effectiveHiddenColumns.has(c.id)),
    [effectiveHiddenColumns],
  );

  const { compactGridTemplate, compactMinWidth } = useMemo(() => {
    const tracks: string[] = [];
    let minSum = 20;
    for (const col of visibleCompactColumns) {
      const customW = compactColumnWidths?.[col.id];
      const baseW = customW ?? DEFAULT_COMPACT_COLUMN_WIDTHS[col.id];
      if (col.id === "name") {
        if (customW !== undefined) {
          tracks.push(`${customW}px`);
          minSum += customW;
        } else {
          tracks.push(`minmax(${col.minWidth}px, 1.8fr)`);
          minSum += col.minWidth;
        }
      } else {
        tracks.push(`${baseW}px`);
        minSum += baseW;
      }
    }
    minSum += Math.max(0, visibleCompactColumns.length - 1) * 8;
    return { compactGridTemplate: tracks.join(" "), compactMinWidth: minSum };
  }, [visibleCompactColumns, compactColumnWidths]);

  const startResizeColumn = (col: CompactColumnMeta, e: React.PointerEvent<HTMLDivElement>) => {
    if (!col.resizable || !onUpdateColumnWidth) return;
    e.preventDefault();
    e.stopPropagation();
    const headerCell = e.currentTarget.parentElement;
    const startWidth =
      headerCell?.getBoundingClientRect().width ??
      compactColumnWidths?.[col.id] ??
      DEFAULT_COMPACT_COLUMN_WIDTHS[col.id];
    const startX = e.clientX;

    colResizeCleanupRef.current?.();
    const onMove = (ev: PointerEvent) => {
      const delta = ev.clientX - startX;
      const clamped = Math.max(col.minWidth, Math.min(560, Math.round(startWidth + delta)));
      onUpdateColumnWidth(col.id, clamped);
    };
    const cleanup = () => {
      window.removeEventListener("pointermove", onMove);
      window.removeEventListener("pointerup", onUp);
      if (colResizeCleanupRef.current === cleanup) {
        colResizeCleanupRef.current = null;
      }
    };
    const onUp = () => {
      cleanup();
    };
    colResizeCleanupRef.current = cleanup;
    window.addEventListener("pointermove", onMove);
    window.addEventListener("pointerup", onUp);
  };

  const renderViewport = () => (
    <div
      ref={viewportRef}
      data-testid="torrent-virtual-viewport"
      role="grid"
      aria-rowcount={torrents.length}
      className="torrent-virtual-viewport"
      style={!isMobileLayout && density === "compact" ? { minWidth: `${compactMinWidth}px` } : undefined}
      onScroll={handleScroll}
    >
      {torrents.length === 0 ? (
        <div className="empty-state" data-testid="torrent-empty-state">
          {totalCount === 0 ? (
            <>
              <p className="empty-state-title">No downloads yet</p>
              <p className="muted-text">
                Add a magnet link or .torrent file to start downloading privately.
              </p>
              {capabilities.canAddTorrent && onOpenAddTorrent && (
                <button
                  type="button"
                  className="btn-primary empty-state-cta"
                  onClick={onOpenAddTorrent}
                >
                  + Add Torrent
                </button>
              )}
            </>
          ) : (
            <>
              <p className="empty-state-title">No matching downloads</p>
              <p className="muted-text">Try a different search term or filter.</p>
              {(filter !== "all" || search.trim() !== "") && (
                <button
                  type="button"
                  className="btn-compact empty-state-cta"
                  onClick={() => {
                    onFilterChange("all");
                    onSearchChange("");
                  }}
                >
                  Reset filters
                </button>
              )}
            </>
          )}
        </div>
      ) : (
        <>
          {!isMobileLayout && density === "compact" && (
            <div
              className="torrent-grid-header"
              role="row"
              style={{ gridTemplateColumns: compactGridTemplate }}
            >
              {visibleCompactColumns.map((col) => (
                <div
                  key={col.id}
                  role="columnheader"
                  className={`col-${col.id} col-align-${col.align ?? "left"}`}
                >
                  <span>{col.label}</span>
                  {col.resizable && (
                    <div
                      role="separator"
                      aria-orientation="vertical"
                      aria-label={`Resize ${col.label} column`}
                      data-testid={`col-resize-${col.id}`}
                      className="col-resize-handle"
                      onPointerDown={(e) => startResizeColumn(col, e)}
                    />
                  )}
                </div>
              ))}
            </div>
          )}
          <div className="torrent-virtual-spacer" style={{ height: `${totalHeight}px` }}>
          {visibleItems.map((item) => {
            if (item.kind === "group") {
              return (
                <div
                  key={`group-${item.groupId}`}
                  role="row"
                  className="torrent-group-row"
                  data-testid={`torrent-group-${item.groupId}`}
                  style={{
                    transform: `translateY(${item.topOffset}px)`,
                    height: `${item.height}px`,
                  }}
                >
                  <div role="gridcell" className="torrent-group-cell">
                    <button
                      type="button"
                      className="torrent-group-header"
                      aria-expanded={!item.collapsed}
                      onClick={() => toggleGroup(item.groupId)}
                    >
                      <span className="torrent-group-title">
                        <span className="torrent-group-chevron" aria-hidden="true">
                          {item.collapsed ? "▸" : "▾"}
                        </span>
                        <span>{item.title}</span>
                        <span className="torrent-group-count">{item.count}</span>
                      </span>
                      <span className="torrent-group-meta">{item.meta}</span>
                    </button>
                  </div>
                </div>
              );
            }

            const torrent = item.torrent;
            const dlRate = downloadRatesById?.get(torrent.id) ?? torrent.download_rate_bps ?? 0;
            const ulRate = uploadRatesById?.get(torrent.id) ?? torrent.upload_rate_bps ?? 0;
            const effectiveH = viewportHeight > 0 ? viewportHeight : defaultViewportHeight;
            const spaceBelowRow = effectiveH - 28 - (item.topOffset + item.height - scrollTop);
            const openMenuUpward =
              item.rowIndex >= 2 &&
              (spaceBelowRow < 164 ||
                (torrents.length >= 4 && item.rowIndex >= torrents.length - 2 && effectiveH < 420));
            return (
              <TorrentRow
                key={torrent.id}
                torrent={torrent}
                etaText={formatTorrentEta(torrent, dlRate)}
                downloadRateBps={dlRate}
                uploadRateBps={ulRate}
                hiddenColumns={!isMobileLayout && density === "compact" ? effectiveHiddenColumns : undefined}
                compactGridTemplate={!isMobileLayout && density === "compact" ? compactGridTemplate : undefined}
                topOffset={item.topOffset}
                rowHeight={item.height}
                isSelected={torrent.id === selectedTorrentId}
                isActionMenuOpen={openMenuTorrentId === torrent.id}
                openMenuUpward={openMenuUpward}
                onToggleActionMenu={setOpenMenuTorrentId}
                isMobileLayout={isMobileLayout}
                density={density}
                progressDisplay={progressDisplay}
                capabilities={capabilities}
                onSelect={onSelectTorrent}
                onPause={onPauseTorrent}
                onResume={onResumeTorrent}
                onRecheck={onRecheckTorrent}
                onRemove={onRemoveTorrent}
                onNotify={onNotify}
              />
            );
          })}
        </div>
        </>
      )}
    </div>
  );

  return (
    <section ref={panelRef} className="torrent-table-panel" aria-label="Torrents">
      {!hidePrimaryToolbar && (
        <search aria-label="Filter and search downloads">
          <div className="toolbar-primary-row">
            <div className="filter-pills" role="group" aria-label="Torrent state filter">
              {FILTERS.map((item) => (
                <button
                  key={item.value}
                  type="button"
                  aria-pressed={filter === item.value}
                  className={`pill-btn ${filter === item.value ? "is-active" : ""}`}
                  onClick={() => onFilterChange(item.value)}
                >
                  {item.label}
                </button>
              ))}
            </div>

            <input
              type="search"
              className="input-search"
              aria-label="Search torrents by name or hash"
              placeholder="Search downloads..."
              value={search}
              onChange={(e) => onSearchChange(e.target.value)}
            />
          </div>
        </search>
      )}

      <div className={ledgerTitle ? "ledger-header-bar" : "toolbar-secondary-row"}>
        <div className={ledgerTitle ? "ledger-title-cluster" : "table-meta-left"}>
          {ledgerTitle && <h1 className="ledger-title">{ledgerTitle}</h1>}
          <span className={ledgerTitle ? "ledger-count-meta" : undefined}>
            Showing <strong>{matchingCount}</strong> of <strong>{totalCount}</strong> torrents
            <span className="sr-only" data-testid="rendered-row-count">
              {visibleRowCount}
            </span>
          </span>
          {serverPaged && (
            <div className="pagination-controls">
              <button
                type="button"
                className="btn-xs"
                disabled={offset <= 0}
                onClick={() => onOffsetChange(Math.max(0, offset - limit))}
              >
                Prev Page
              </button>
              <span>
                {offset}–{Math.min(matchingCount, offset + limit)}
              </span>
              <button
                type="button"
                className="btn-xs"
                disabled={offset + limit >= matchingCount}
                onClick={() => onOffsetChange(offset + limit)}
              >
                Next Page
              </button>
            </div>
          )}
        </div>

        <div className={ledgerTitle ? "ledger-toolbar-right" : "sort-controls-group"}>
          <div className="sort-controls-group">
          <div className="sort-menu-wrap" ref={sortMenuRef}>
            <button
              ref={sortPickerBtnRef}
              type="button"
              className="btn-compact sort-picker-btn"
              data-testid="sort-picker-btn"
              aria-haspopup="menu"
              aria-expanded={sortMenuOpen}
              aria-label="Sort torrents by"
              onClick={() => setSortMenuOpen((o) => !o)}
            >
              <span>
                Sort: {SORT_FIELDS.find((f) => f.value === sort)?.label ?? "Added"} ▾
              </span>
            </button>
            {sortMenuOpen && (
              <div
                ref={sortPopoverRef}
                className="sort-menu-popover"
                role="menu"
                aria-label="Sort torrents by"
                data-testid="sort-menu-popover"
                onKeyDown={(e) => {
                  const items = Array.from(
                    sortPopoverRef.current?.querySelectorAll<HTMLButtonElement>('[role="menuitemradio"]') ?? [],
                  );
                  if (items.length === 0) return;
                  const idx = items.indexOf(document.activeElement as HTMLButtonElement);
                  if (e.key === "ArrowDown") {
                    e.preventDefault();
                    items[(idx + 1) % items.length]?.focus();
                  } else if (e.key === "ArrowUp") {
                    e.preventDefault();
                    items[(idx - 1 + items.length) % items.length]?.focus();
                  } else if (e.key === "Home") {
                    e.preventDefault();
                    items[0]?.focus();
                  } else if (e.key === "End") {
                    e.preventDefault();
                    items[items.length - 1]?.focus();
                  }
                }}
              >
                {SORT_FIELDS.map((f) => {
                  const selected = sort === f.value;
                  return (
                    <button
                      key={f.value}
                      type="button"
                      role="menuitemradio"
                      aria-checked={selected}
                      className={`sort-menu-item ${selected ? "is-active" : ""}`}
                      onClick={() => {
                        onSortChange(f.value);
                        setSortMenuOpen(false);
                        sortPickerBtnRef.current?.focus();
                      }}
                    >
                      <span className="sort-check" aria-hidden="true">
                        {selected ? "✓" : ""}
                      </span>
                      <span>{f.label}</span>
                    </button>
                  );
                })}
              </div>
            )}
          </div>
          <button
            type="button"
            className="btn-compact"
            onClick={onDescToggle}
            aria-label="Toggle sort direction"
          >
            {desc ? "Desc ↓" : "Asc ↑"}
          </button>
          {(onOpenCreateTorrent ||
            onOpenTrackerManager ||
            onToggleAltSpeed ||
            (!isMobileLayout && density === "compact" && onToggleColumnVisibility)) && (
            <div className="columns-menu-wrap" ref={columnsMenuRef}>
              <button
                ref={columnsPickerBtnRef}
                type="button"
                className="btn-compact"
                data-testid="columns-picker-btn"
                aria-label="Tools and columns"
                aria-haspopup="true"
                aria-expanded={columnsMenuOpen}
                onClick={() => setColumnsMenuOpen((o) => !o)}
              >
                Tools ▾
              </button>
              {columnsMenuOpen && (
                <div className="columns-menu-popover ledger-tools-popover" role="group" aria-label="Tools and columns">
                  {(onOpenCreateTorrent || onOpenTrackerManager || onToggleAltSpeed) && (
                    <div className="tools-menu-section">
                      <div className="columns-menu-head">
                        <span>Tools</span>
                      </div>
                      {onOpenCreateTorrent && (
                        <button
                          type="button"
                          className="tools-menu-action"
                          data-testid="open-create-torrent-btn"
                          onClick={() => {
                            setColumnsMenuOpen(false);
                            onOpenCreateTorrent();
                          }}
                        >
                          <span>Create Torrent</span>
                        </button>
                      )}
                      {onOpenTrackerManager && (
                        <button
                          type="button"
                          className="tools-menu-action"
                          data-testid="open-tracker-manager-btn"
                          onClick={() => {
                            setColumnsMenuOpen(false);
                            onOpenTrackerManager();
                          }}
                        >
                          <span>Manage Trackers</span>
                        </button>
                      )}
                      {onToggleAltSpeed && (
                        <button
                          type="button"
                          className={`tools-menu-action ${altSpeedActive ? "is-active" : ""}`}
                          data-testid="tools-alt-speed-btn"
                          onClick={() => {
                            setColumnsMenuOpen(false);
                            onToggleAltSpeed();
                          }}
                        >
                          <span>{altSpeedActive ? "Alt-Speed: On" : "Alt-Speed Limits"}</span>
                        </button>
                      )}
                    </div>
                  )}

                  {!isMobileLayout && density === "compact" && onToggleColumnVisibility && (
                    <div className="tools-menu-section">
                      <div className="columns-menu-head">
                        <span>Visible columns</span>
                        {onResetColumns && (
                          <button
                            type="button"
                            className="btn-xs btn-ghost"
                            onClick={() => {
                              onResetColumns();
                              setColumnsMenuOpen(false);
                            }}
                          >
                            Reset
                          </button>
                        )}
                      </div>
                      {COMPACT_COLUMNS.filter((c) => c.id !== "name").map((col) => {
                        const checked = !userHiddenColumns.has(col.id);
                        return (
                          <label key={col.id} className="inline-check columns-menu-item">
                            <input
                              type="checkbox"
                              checked={checked}
                              data-testid={`column-toggle-${col.id}`}
                              onChange={() => onToggleColumnVisibility(col.id)}
                            />
                            <span>{col.label}</span>
                          </label>
                        );
                      })}
                    </div>
                  )}
                </div>
              )}
            </div>
          )}
          {(totalCount > limit || serverPaged) && (
            <label
              className="inline-check server-paged-toggle is-subtle"
              title="Load large lists one page at a time from the server"
            >
              <input
                type="checkbox"
                checked={serverPaged}
                onChange={(e) => onServerPagedToggle(e.target.checked)}
              />
              <span>Server Paged</span>
            </label>
          )}
          </div>
        </div>
      </div>

      {!isMobileLayout && density === "compact" ? (
        <div ref={scrollWrapRef} className="compact-table-scroll">
          {renderViewport()}
        </div>
      ) : (
        renderViewport()
      )}

      {footerSummary && !isMobileLayout && (
        <footer className="ledger-footer-bar" aria-label="Session summary">
          <span>{footerSummary}</span>
          <span className="ledger-footer-hint">Press Ctrl+K for command palette</span>
        </footer>
      )}
    </section>
  );
};
