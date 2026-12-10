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
  if (elapsedMs < 1_000) {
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
 * filtered/sorted torrent rows, per-torrent rate estimates, and optional server-paged queries.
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

  const deltaStateRef = useRef<DeltaSyncState>(deltaState);
  deltaStateRef.current = deltaState;
  const lastPacketRef = useRef<{ byId: ReadonlyMap<number, TorrentView>; packet: DeltaSyncPacket } | null>(
    null,
  );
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

    const unsubscribe = transport.subscribeDeltaSync(
      // Not `.rid`: mid chunk-series that revision is only partly applied.
      deltaStateResumeRid(deltaStateRef.current),
      (packet) => {
        const prev = deltaStateRef.current;
        const next = applyDeltaPacket(prev, packet);
        deltaStateRef.current = next;
        lastPacketRef.current = { byId: next.byId, packet };
        setDeltaState(next);

        const now = Date.now();
        const sample = sampleRef.current;
        let dlChanged = false;
        let ulChanged = false;

        const updateRatesForTorrent = (id: number, t: TorrentView) => {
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
        };

        if (packet.full_update) {
          sample.prevDl.clear();
          sample.prevUl.clear();
          const prevDlSize = sample.dlRates.size;
          const prevUlSize = sample.ulRates.size;
          sample.dlRates.clear();
          sample.ulRates.clear();
          for (const [id, t] of next.byId) {
            updateRatesForTorrent(id, t);
          }
          if (prevDlSize > 0 && sample.dlRates.size === 0) dlChanged = true;
          if (prevUlSize > 0 && sample.ulRates.size === 0) ulChanged = true;
        } else {
          for (const id of packet.removed ?? []) {
            sample.prevDl.delete(id);
            sample.prevUl.delete(id);
            if (sample.dlRates.delete(id)) dlChanged = true;
            if (sample.ulRates.delete(id)) ulChanged = true;
          }
          for (const item of packet.torrents ?? []) {
            const latest = next.byId.get(item.id);
            if (latest) updateRatesForTorrent(item.id, latest);
          }
          for (const patch of packet.patches ?? []) {
            const latest = next.byId.get(patch.id);
            if (latest) updateRatesForTorrent(patch.id, latest);
          }
        }

        if (dlChanged) setDownloadRatesById(new Map(sample.dlRates));
        if (ulChanged) setUploadRatesById(new Map(sample.ulRates));
      },
      setWsState,
    );

    return () => {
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
    const pktEntry = lastPacketRef.current;
    if (
      cached &&
      pktEntry &&
      pktEntry.byId === deltaState.byId &&
      !pktEntry.packet.full_update &&
      (pktEntry.packet.removed?.length ?? 0) === 0 &&
      (pktEntry.packet.torrents?.length ?? 0) === 0 &&
      cached.filter === filter &&
      cached.search === search &&
      cached.sort === sort &&
      cached.desc === desc &&
      !patchAffectsFilterOrSort(pktEntry.packet.patches ?? [], filter, search, sort)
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
