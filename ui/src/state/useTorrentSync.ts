import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import type { ControlTransport, WsConnectionState } from "../transport/ControlTransport";
import type {
  DeltaSyncPacket,
  PaginatedTorrentsResponse,
  TorrentFilter,
  TorrentPatch,
  TorrentSortField,
  TorrentView,
} from "../types/api";
import {
  applyDeltaPacket,
  createEmptyDeltaState,
  deltaStateResumeRid,
  filterAndSortTorrents,
  type DeltaSyncState,
} from "./deltaStore";

export const TELEMETRY_FLUSH_INTERVAL_MS = 1_000;

export interface UseTorrentSyncOptions {
  transport: ControlTransport;
  enabled: boolean;
  filter: TorrentFilter;
  search: string;
  sort: TorrentSortField;
  desc: boolean;
  serverPaged: boolean;
  offset: number;
  limit: number;
}

export interface UseTorrentSyncResult {
  deltaState: DeltaSyncState;
  visibleTorrents: TorrentView[];
  downloadRatesById: ReadonlyMap<number, number>;
  uploadRatesById: ReadonlyMap<number, number>;
  wsState: WsConnectionState;
  serverPage: PaginatedTorrentsResponse | null;
  serverQueryLoading: boolean;
  serverQueryError: string | null;
  refreshServerPage: () => Promise<void>;
}

function patchHasStructuralChange(prev: TorrentView | undefined, patch: TorrentPatch): boolean {
  if (!prev) return true;
  if (patch.name !== undefined && patch.name !== prev.name) return true;
  if (patch.save_path !== undefined && patch.save_path !== prev.save_path) return true;
  if (patch.ui_state !== undefined && patch.ui_state !== prev.ui_state) return true;
  if (patch.paused !== undefined && patch.paused !== prev.paused) return true;
  if (patch.metadata_known !== undefined && patch.metadata_known !== prev.metadata_known) {
    return true;
  }
  if (patch.is_finished !== undefined && patch.is_finished !== prev.is_finished) return true;
  if (patch.is_seeding !== undefined && patch.is_seeding !== prev.is_seeding) return true;
  if (patch.total_size !== undefined && patch.total_size !== prev.total_size) return true;
  if (patch.num_pieces !== undefined && patch.num_pieces !== prev.num_pieces) return true;
  if (
    patch.awaiting_file_selection !== undefined &&
    patch.awaiting_file_selection !== prev.awaiting_file_selection
  ) {
    return true;
  }
  if (patch.quarantine_cleared && prev.quarantine_reason != null) return true;
  if (patch.quarantine_reason !== undefined && patch.quarantine_reason !== prev.quarantine_reason) {
    return true;
  }
  if (
    patch.has_unregistered_tracker !== undefined &&
    patch.has_unregistered_tracker !== prev.has_unregistered_tracker
  ) {
    return true;
  }
  if (patch.primary_tracker_domain_cleared && prev.primary_tracker_domain != null) return true;
  if (
    patch.primary_tracker_domain !== undefined &&
    patch.primary_tracker_domain !== prev.primary_tracker_domain
  ) {
    return true;
  }
  return false;
}

function packetRequiresImmediateFlush(
  prev: DeltaSyncState,
  next: DeltaSyncState,
  packet: DeltaSyncPacket,
): boolean {
  if (packet.full_update) return true;
  if ((packet.removed?.length ?? 0) > 0) return true;
  if ((packet.torrents?.length ?? 0) > 0) return true;
  if (
    prev.stats.total_torrents !== next.stats.total_torrents ||
    prev.stats.active_torrents !== next.stats.active_torrents ||
    prev.stats.paused_torrents !== next.stats.paused_torrents ||
    prev.stats.seeding_torrents !== next.stats.seeding_torrents
  ) {
    return true;
  }
  for (const patch of packet.patches ?? []) {
    if (patchHasStructuralChange(prev.byId.get(patch.id), patch)) {
      return true;
    }
  }
  return false;
}

function patchAffectsFilterOrSort(
  patches: TorrentPatch[],
  filter: TorrentFilter,
  search: string,
  sort: TorrentSortField,
): boolean {
  const hasSearch = search.trim().length > 0;
  for (const p of patches) {
    if (filter !== "all") {
      if (p.paused !== undefined || p.is_finished !== undefined || p.is_seeding !== undefined) {
        return true;
      }
    }
    if (hasSearch && p.name !== undefined) {
      return true;
    }
    switch (sort) {
      case "id":
        break;
      case "name":
        if (p.name !== undefined) return true;
        break;
      case "size":
        if (p.total_size !== undefined) return true;
        break;
      case "progress":
        if (p.progress_ppm !== undefined) return true;
        break;
      case "left_bytes":
        if (p.left_bytes !== undefined) return true;
        break;
      case "downloaded":
        if (p.downloaded_delta !== undefined) return true;
        break;
      case "uploaded":
        if (p.uploaded_delta !== undefined) return true;
        break;
      case "peers":
        if (p.connected_peers !== undefined) return true;
        break;
    }
  }
  return false;
}

interface FallbackRateSample {
  ts: number;
  bytes: number;
}

function computeNextFallbackRate(
  prevSample: FallbackRateSample | undefined,
  prevRate: number,
  currentBytes: number,
  now: number,
  stopped: boolean,
  samples: Map<number, FallbackRateSample>,
  id: number,
): number {
  if (stopped) {
    samples.set(id, { ts: now, bytes: currentBytes });
    return 0;
  }
  if (!prevSample) {
    samples.set(id, { ts: now, bytes: currentBytes });
    return prevRate;
  }
  const elapsedMs = now - prevSample.ts;
  if (elapsedMs < TELEMETRY_FLUSH_INTERVAL_MS) {
    return prevRate;
  }
  const dtSec = Math.max(1, elapsedMs / 1000);
  const instant =
    currentBytes > prevSample.bytes ? (currentBytes - prevSample.bytes) / dtSec : 0;
  samples.set(id, { ts: now, bytes: currentBytes });
  if (instant === 0 && prevRate < 1) {
    return 0;
  }
  const blended = prevRate > 0 ? 0.35 * instant + 0.65 * prevRate : instant;
  const rounded = Math.round(blended);
  return rounded < 1 && instant === 0 ? 0 : rounded;
}

/**
 * Subscribes to delta-sync frames from the daemon or desktop bridge and maintains derived
 * filtered/sorted torrent rows, 1 Hz synchronized numeric telemetry, and server-paged queries.
 */
export function useTorrentSync(options: UseTorrentSyncOptions): UseTorrentSyncResult {
  const { transport, enabled, filter, search, sort, desc, serverPaged, offset, limit } = options;

  const [deltaState, setDeltaState] = useState<DeltaSyncState>(createEmptyDeltaState);
  const [downloadRatesById, setDownloadRatesById] = useState<ReadonlyMap<number, number>>(
    () => new Map(),
  );
  const [uploadRatesById, setUploadRatesById] = useState<ReadonlyMap<number, number>>(
    () => new Map(),
  );
  const [wsState, setWsState] = useState<WsConnectionState>("disconnected");
  const [serverPage, setServerPage] = useState<PaginatedTorrentsResponse | null>(null);
  const [serverQueryLoading, setServerQueryLoading] = useState(false);
  const [serverQueryError, setServerQueryError] = useState<string | null>(null);

  const latestStateRef = useRef<DeltaSyncState>(deltaState);
  const lastRenderBatchRef = useRef<{
    byId: ReadonlyMap<number, TorrentView>;
    hadStructuralChange: boolean;
    patches: TorrentPatch[];
  } | null>(null);
  const sortOrderCacheRef = useRef<{
    byId: ReadonlyMap<number, TorrentView>;
    filter: TorrentFilter;
    search: string;
    sort: TorrentSortField;
    desc: boolean;
    orderedResultIds: number[];
  } | null>(null);
  const sampleRef = useRef<{
    prevDl: Map<number, FallbackRateSample>;
    prevUl: Map<number, FallbackRateSample>;
    dlRates: Map<number, number>;
    ulRates: Map<number, number>;
  }>({
    prevDl: new Map(),
    prevUl: new Map(),
    dlRates: new Map(),
    ulRates: new Map(),
  });

  useEffect(() => {
    if (!enabled) {
      setWsState("disconnected");
      return;
    }

    let lastCommittedTs = 0;
    let flushTimer: ReturnType<typeof setTimeout> | null = null;
    let pendingFullUpdate = false;
    let pendingStructural = false;
    const pendingRemoved = new Set<number>();
    const pendingTouched = new Set<number>();
    let pendingPatches: TorrentPatch[] = [];

    const clearFlushTimer = () => {
      if (flushTimer !== null) {
        clearTimeout(flushTimer);
        flushTimer = null;
      }
    };

    const updateRatesForTorrent = (
      id: number,
      t: TorrentView,
      now: number,
      sample: typeof sampleRef.current,
    ): { dlChanged: boolean; ulChanged: boolean } => {
      let dlChanged = false;
      let ulChanged = false;

      const prevDlRate = sample.dlRates.get(id) ?? 0;
      let dlRate: number;
      if (typeof t.download_rate_bps === "number") {
        sample.prevDl.set(id, { ts: now, bytes: t.downloaded_delta });
        dlRate = t.paused || t.is_finished ? 0 : Math.max(0, t.download_rate_bps);
      } else {
        dlRate = computeNextFallbackRate(
          sample.prevDl.get(id),
          prevDlRate,
          t.downloaded_delta,
          now,
          t.paused || t.is_finished,
          sample.prevDl,
          id,
        );
      }
      if (dlRate > 0) {
        if (prevDlRate !== dlRate) {
          sample.dlRates.set(id, dlRate);
          dlChanged = true;
        }
      } else if (sample.dlRates.delete(id)) {
        dlChanged = true;
      }

      const prevUlRate = sample.ulRates.get(id) ?? 0;
      let ulRate: number;
      if (typeof t.upload_rate_bps === "number") {
        sample.prevUl.set(id, { ts: now, bytes: t.uploaded_delta });
        ulRate = t.paused ? 0 : Math.max(0, t.upload_rate_bps);
      } else {
        ulRate = computeNextFallbackRate(
          sample.prevUl.get(id),
          prevUlRate,
          t.uploaded_delta,
          now,
          t.paused,
          sample.prevUl,
          id,
        );
      }
      if (ulRate > 0) {
        if (prevUlRate !== ulRate) {
          sample.ulRates.set(id, ulRate);
          ulChanged = true;
        }
      } else if (sample.ulRates.delete(id)) {
        ulChanged = true;
      }

      return { dlChanged, ulChanged };
    };

    const commitVisibleState = (now: number) => {
      clearFlushTimer();
      const next = latestStateRef.current;
      const sample = sampleRef.current;
      let dlChanged = false;
      let ulChanged = false;

      if (pendingFullUpdate) {
        sample.prevDl.clear();
        sample.prevUl.clear();
        const prevDlSize = sample.dlRates.size;
        const prevUlSize = sample.ulRates.size;
        sample.dlRates.clear();
        sample.ulRates.clear();
        for (const [id, t] of next.byId) {
          const delta = updateRatesForTorrent(id, t, now, sample);
          if (delta.dlChanged) dlChanged = true;
          if (delta.ulChanged) ulChanged = true;
        }
        if (prevDlSize > 0 && sample.dlRates.size === 0) dlChanged = true;
        if (prevUlSize > 0 && sample.ulRates.size === 0) ulChanged = true;
      } else {
        for (const id of pendingRemoved) {
          sample.prevDl.delete(id);
          sample.prevUl.delete(id);
          if (sample.dlRates.delete(id)) dlChanged = true;
          if (sample.ulRates.delete(id)) ulChanged = true;
        }
        for (const id of pendingTouched) {
          const latest = next.byId.get(id);
          if (latest) {
            const delta = updateRatesForTorrent(id, latest, now, sample);
            if (delta.dlChanged) dlChanged = true;
            if (delta.ulChanged) ulChanged = true;
          }
        }
      }

      lastRenderBatchRef.current = {
        byId: next.byId,
        hadStructuralChange: pendingStructural,
        patches: pendingPatches,
      };
      pendingFullUpdate = false;
      pendingStructural = false;
      pendingRemoved.clear();
      pendingTouched.clear();
      pendingPatches = [];
      lastCommittedTs = now;

      setDeltaState(next);
      if (dlChanged) setDownloadRatesById(new Map(sample.dlRates));
      if (ulChanged) setUploadRatesById(new Map(sample.ulRates));
    };

    const unsubscribe = transport.subscribeDeltaSync(
      // Not `.rid`: mid chunk-series that revision is only partly applied.
      deltaStateResumeRid(latestStateRef.current),
      (packet) => {
        const prev = latestStateRef.current;
        const next = applyDeltaPacket(prev, packet);
        latestStateRef.current = next;

        const immediate = packetRequiresImmediateFlush(prev, next, packet);
        if (packet.full_update) {
          pendingFullUpdate = true;
          pendingStructural = true;
          pendingRemoved.clear();
          pendingTouched.clear();
          pendingPatches = [];
        } else {
          if (immediate) {
            pendingStructural = true;
          }
          for (const id of packet.removed ?? []) {
            pendingRemoved.add(id);
            pendingTouched.delete(id);
          }
          for (const item of packet.torrents ?? []) {
            pendingTouched.add(item.id);
          }
          for (const patch of packet.patches ?? []) {
            pendingTouched.add(patch.id);
            if (pendingPatches.length < 2_000) {
              pendingPatches.push(patch);
            } else {
              pendingStructural = true;
            }
          }
        }

        const now = Date.now();
        const elapsedMs = now - lastCommittedTs;
        if (immediate || lastCommittedTs === 0 || elapsedMs >= TELEMETRY_FLUSH_INTERVAL_MS) {
          commitVisibleState(now);
        } else if (flushTimer === null) {
          const waitMs = Math.max(1, TELEMETRY_FLUSH_INTERVAL_MS - elapsedMs);
          flushTimer = setTimeout(() => {
            commitVisibleState(Date.now());
          }, waitMs);
        }
      },
      setWsState,
    );

    return () => {
      clearFlushTimer();
      unsubscribe();
    };
  }, [transport, enabled]);

  const refreshServerPage = useCallback(async () => {
    if (!enabled) return;
    setServerQueryLoading(true);
    setServerQueryError(null);
    try {
      const resp = await transport.listTorrents({
        filter,
        search: search || undefined,
        sort,
        desc,
        offset,
        limit,
      });
      setServerPage(resp);
    } catch (err) {
      setServerQueryError(err instanceof Error ? err.message : "Failed to query torrents");
    } finally {
      setServerQueryLoading(false);
    }
  }, [transport, enabled, filter, search, sort, desc, offset, limit]);

  useEffect(() => {
    if (enabled && serverPaged) {
      void refreshServerPage();
    }
  }, [enabled, serverPaged, refreshServerPage]);

  const liveFilteredTorrents = useMemo(() => {
    const cached = sortOrderCacheRef.current;
    const batch = lastRenderBatchRef.current;
    if (
      cached &&
      batch &&
      batch.byId === deltaState.byId &&
      !batch.hadStructuralChange &&
      cached.filter === filter &&
      cached.search === search &&
      cached.sort === sort &&
      cached.desc === desc &&
      !patchAffectsFilterOrSort(batch.patches, filter, search, sort)
    ) {
      const fastList: TorrentView[] = [];
      for (const id of cached.orderedResultIds) {
        const item = deltaState.byId.get(id);
        if (item) fastList.push(item);
      }
      sortOrderCacheRef.current = {
        ...cached,
        byId: deltaState.byId,
      };
      return fastList;
    }

    const sorted = filterAndSortTorrents(
      deltaState.byId,
      deltaState.orderedIds,
      filter,
      search,
      sort,
      desc,
    );
    sortOrderCacheRef.current = {
      byId: deltaState.byId,
      filter,
      search,
      sort,
      desc,
      orderedResultIds: sorted.map((item) => item.id),
    };
    return sorted;
  }, [deltaState.byId, deltaState.orderedIds, filter, search, sort, desc]);

  const visibleTorrents = serverPaged && serverPage ? serverPage.items : liveFilteredTorrents;

  return {
    deltaState,
    visibleTorrents,
    downloadRatesById,
    uploadRatesById,
    wsState,
    serverPage,
    serverQueryLoading,
    serverQueryError,
    refreshServerPage,
  };
}
