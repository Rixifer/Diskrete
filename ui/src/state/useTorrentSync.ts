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
    ts: number;
    prevDownloaded: Map<number, number>;
    prevUploaded: Map<number, number>;
    dlRates: Map<number, number>;
    ulRates: Map<number, number>;
  }>({
    ts: Date.now(),
    prevDownloaded: new Map(),
    prevUploaded: new Map(),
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
        const dtSec = Math.max(0.25, (now - sample.ts) / 1000);
        let dlChanged = false;
        let ulChanged = false;

        const updateRatesForTorrent = (id: number, t: TorrentView) => {
          const oldDl = sample.prevDownloaded.get(id);
          sample.prevDownloaded.set(id, t.downloaded_delta);
          let dlRate = 0;
          if (typeof t.download_rate_bps === "number" && t.download_rate_bps > 0) {
            dlRate = t.download_rate_bps;
          } else if (oldDl !== undefined && t.downloaded_delta > oldDl) {
            dlRate = (t.downloaded_delta - oldDl) / dtSec;
          } else if (!t.paused && !t.is_finished) {
            dlRate = sample.dlRates.get(id) ?? 0;
          }
          const prevDlRate = sample.dlRates.get(id) ?? 0;
          if (dlRate > 0) {
            if (prevDlRate !== dlRate) {
              sample.dlRates.set(id, dlRate);
              dlChanged = true;
            }
          } else if (sample.dlRates.delete(id)) {
            dlChanged = true;
          }

          const oldUl = sample.prevUploaded.get(id);
          sample.prevUploaded.set(id, t.uploaded_delta);
          let ulRate = 0;
          if (typeof t.upload_rate_bps === "number" && t.upload_rate_bps > 0) {
            ulRate = t.upload_rate_bps;
          } else if (oldUl !== undefined && t.uploaded_delta > oldUl) {
            ulRate = (t.uploaded_delta - oldUl) / dtSec;
          } else if (!t.paused) {
            ulRate = sample.ulRates.get(id) ?? 0;
          }
          const prevUlRate = sample.ulRates.get(id) ?? 0;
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
          sample.prevDownloaded.clear();
          sample.prevUploaded.clear();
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
            sample.prevDownloaded.delete(id);
            sample.prevUploaded.delete(id);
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

        sample.ts = now;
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
