import type {
  DeltaSyncPacket,
  ServerStatsView,
  TorrentFilter,
  TorrentPatch,
  TorrentSortField,
  TorrentView,
} from "../types/api";
import {
  advanceDeltaResume,
  createDeltaResumeState,
  deltaResumeRid,
  type DeltaResumeState,
} from "../transport/deltaResume";

interface NormalizedTorrentKeys {
  lowerName: string;
  lowerV1: string;
  lowerV2: string;
}

const TORRENT_KEY_CACHE = new WeakMap<TorrentView, NormalizedTorrentKeys>();

function getNormalizedKeys(t: TorrentView): NormalizedTorrentKeys {
  let cached = TORRENT_KEY_CACHE.get(t);
  if (!cached) {
    cached = {
      lowerName: t.name.toLowerCase(),
      lowerV1: t.info_hash_v1.toLowerCase(),
      lowerV2: t.info_hash_v2 ? t.info_hash_v2.toLowerCase() : "",
    };
    TORRENT_KEY_CACHE.set(t, cached);
  }
  return cached;
}

export interface DeltaSyncState {
  /**
   * `rid` of the last applied packet. Every chunk of a chunked update carries the same `rid`,
   * so mid-series this revision is only partly applied: resume a subscription from
   * {@link deltaStateResumeRid}, never from this field.
   */
  rid: number;
  byId: Map<number, TorrentView>;
  orderedIds: number[];
  stats: ServerStatsView;
  hasInitialSnapshot: boolean;
  /** Which revision has been applied completely (chunk series are atomic for resume). */
  resume: DeltaResumeState;
}

export const EMPTY_SERVER_STATS: ServerStatsView = {
  rid: 0,
  total_torrents: 0,
  active_torrents: 0,
  paused_torrents: 0,
  seeding_torrents: 0,
  connected_peers: 0,
  total_uploaded: 0,
  total_downloaded: 0,
};

/** Creates an empty client-side delta-sync store at revision 0. */
export function createEmptyDeltaState(): DeltaSyncState {
  return {
    rid: 0,
    byId: new Map<number, TorrentView>(),
    orderedIds: [],
    stats: EMPTY_SERVER_STATS,
    hasInitialSnapshot: false,
    resume: createDeltaResumeState(0),
  };
}

/**
 * The `since_rid` a (re)subscription must ask for: the last completely applied revision, or `0`
 * (a complete `full_update`) while a chunk series is unfinished or was abandoned.
 */
export function deltaStateResumeRid(state: DeltaSyncState): number {
  return deltaResumeRid(state.resume);
}

function areTorrentViewsEqual(a: TorrentView, b: TorrentView): boolean {
  return (
    a.id === b.id &&
    a.generation === b.generation &&
    a.name === b.name &&
    a.info_hash_v1 === b.info_hash_v1 &&
    (a.info_hash_v2 ?? null) === (b.info_hash_v2 ?? null) &&
    a.save_path === b.save_path &&
    a.ui_state === b.ui_state &&
    a.is_private === b.is_private &&
    a.paused === b.paused &&
    a.metadata_known === b.metadata_known &&
    a.is_finished === b.is_finished &&
    a.is_seeding === b.is_seeding &&
    a.progress_ppm === b.progress_ppm &&
    a.num_pieces === b.num_pieces &&
    a.num_have === b.num_have &&
    a.num_flushed === b.num_flushed &&
    a.total_size === b.total_size &&
    a.left_bytes === b.left_bytes &&
    a.uploaded_delta === b.uploaded_delta &&
    a.downloaded_delta === b.downloaded_delta &&
    a.connected_peers === b.connected_peers &&
    a.known_peers === b.known_peers &&
    a.banned_peers === b.banned_peers &&
    (a.encrypted_peers ?? 0) === (b.encrypted_peers ?? 0) &&
    (a.mse_fallback_peers ?? 0) === (b.mse_fallback_peers ?? 0) &&
    (a.blocked_internal_peers ?? 0) === (b.blocked_internal_peers ?? 0) &&
    (a.awaiting_file_selection ?? false) === (b.awaiting_file_selection ?? false) &&
    (a.paused_for_exit_change ?? false) === (b.paused_for_exit_change ?? false) &&
    (a.quarantine_reason ?? null) === (b.quarantine_reason ?? null) &&
    (a.has_unregistered_tracker ?? false) === (b.has_unregistered_tracker ?? false) &&
    (a.primary_tracker_domain ?? null) === (b.primary_tracker_domain ?? null) &&
    (a.download_rate_bps ?? 0) === (b.download_rate_bps ?? 0) &&
    (a.upload_rate_bps ?? 0) === (b.upload_rate_bps ?? 0) &&
    (a.eta_secs ?? null) === (b.eta_secs ?? null)
  );
}

function applyTorrentPatch(existing: TorrentView, patch: TorrentPatch): TorrentView {
  let changed = false;
  const next: TorrentView = { ...existing };

  if (patch.name !== undefined && patch.name !== existing.name) {
    next.name = patch.name;
    changed = true;
  }
  if (patch.save_path !== undefined && patch.save_path !== existing.save_path) {
    next.save_path = patch.save_path;
    changed = true;
  }
  if (patch.ui_state !== undefined && patch.ui_state !== existing.ui_state) {
    next.ui_state = patch.ui_state;
    changed = true;
  }
  if (patch.paused !== undefined && patch.paused !== existing.paused) {
    next.paused = patch.paused;
    changed = true;
  }
  if (patch.metadata_known !== undefined && patch.metadata_known !== existing.metadata_known) {
    next.metadata_known = patch.metadata_known;
    changed = true;
  }
  if (patch.is_finished !== undefined && patch.is_finished !== existing.is_finished) {
    next.is_finished = patch.is_finished;
    changed = true;
  }
  if (patch.is_seeding !== undefined && patch.is_seeding !== existing.is_seeding) {
    next.is_seeding = patch.is_seeding;
    changed = true;
  }
  if (patch.progress_ppm !== undefined && patch.progress_ppm !== existing.progress_ppm) {
    next.progress_ppm = patch.progress_ppm;
    changed = true;
  }
  if (patch.num_pieces !== undefined && patch.num_pieces !== existing.num_pieces) {
    next.num_pieces = patch.num_pieces;
    changed = true;
  }
  if (patch.num_have !== undefined && patch.num_have !== existing.num_have) {
    next.num_have = patch.num_have;
    changed = true;
  }
  if (patch.num_flushed !== undefined && patch.num_flushed !== existing.num_flushed) {
    next.num_flushed = patch.num_flushed;
    changed = true;
  }
  if (patch.total_size !== undefined && patch.total_size !== existing.total_size) {
    next.total_size = patch.total_size;
    changed = true;
  }
  if (patch.left_bytes !== undefined && patch.left_bytes !== existing.left_bytes) {
    next.left_bytes = patch.left_bytes;
    changed = true;
  }
  if (
    patch.download_rate_bps !== undefined &&
    patch.download_rate_bps !== existing.download_rate_bps
  ) {
    next.download_rate_bps = patch.download_rate_bps;
    changed = true;
  }
  if (
    patch.upload_rate_bps !== undefined &&
    patch.upload_rate_bps !== existing.upload_rate_bps
  ) {
    next.upload_rate_bps = patch.upload_rate_bps;
    changed = true;
  }
  if (patch.eta_cleared) {
    if (existing.eta_secs != null) {
      next.eta_secs = null;
      changed = true;
    }
  } else if (patch.eta_secs !== undefined && patch.eta_secs !== existing.eta_secs) {
    next.eta_secs = patch.eta_secs;
    changed = true;
  }
  if (patch.uploaded_delta !== undefined && patch.uploaded_delta !== existing.uploaded_delta) {
    next.uploaded_delta = patch.uploaded_delta;
    changed = true;
  }
  if (patch.downloaded_delta !== undefined && patch.downloaded_delta !== existing.downloaded_delta) {
    next.downloaded_delta = patch.downloaded_delta;
    changed = true;
  }
  if (patch.connected_peers !== undefined && patch.connected_peers !== existing.connected_peers) {
    next.connected_peers = patch.connected_peers;
    changed = true;
  }
  if (patch.known_peers !== undefined && patch.known_peers !== existing.known_peers) {
    next.known_peers = patch.known_peers;
    changed = true;
  }
  if (patch.banned_peers !== undefined && patch.banned_peers !== existing.banned_peers) {
    next.banned_peers = patch.banned_peers;
    changed = true;
  }
  if (patch.encrypted_peers !== undefined && patch.encrypted_peers !== existing.encrypted_peers) {
    next.encrypted_peers = patch.encrypted_peers;
    changed = true;
  }
  if (
    patch.mse_fallback_peers !== undefined &&
    patch.mse_fallback_peers !== existing.mse_fallback_peers
  ) {
    next.mse_fallback_peers = patch.mse_fallback_peers;
    changed = true;
  }
  if (
    patch.blocked_internal_peers !== undefined &&
    patch.blocked_internal_peers !== existing.blocked_internal_peers
  ) {
    next.blocked_internal_peers = patch.blocked_internal_peers;
    changed = true;
  }
  if (
    patch.awaiting_file_selection !== undefined &&
    patch.awaiting_file_selection !== existing.awaiting_file_selection
  ) {
    next.awaiting_file_selection = patch.awaiting_file_selection;
    changed = true;
  }
  if (
    patch.paused_for_exit_change !== undefined &&
    patch.paused_for_exit_change !== (existing.paused_for_exit_change ?? false)
  ) {
    next.paused_for_exit_change = patch.paused_for_exit_change;
    changed = true;
  }
  if (patch.quarantine_cleared) {
    if (existing.quarantine_reason) {
      next.quarantine_reason = null;
      changed = true;
    }
  } else if (
    patch.quarantine_reason !== undefined &&
    patch.quarantine_reason !== existing.quarantine_reason
  ) {
    next.quarantine_reason = patch.quarantine_reason;
    changed = true;
  }
  if (
    patch.has_unregistered_tracker !== undefined &&
    patch.has_unregistered_tracker !== existing.has_unregistered_tracker
  ) {
    next.has_unregistered_tracker = patch.has_unregistered_tracker;
    changed = true;
  }
  if (patch.primary_tracker_domain_cleared) {
    if (existing.primary_tracker_domain) {
      next.primary_tracker_domain = null;
      changed = true;
    }
  } else if (
    patch.primary_tracker_domain !== undefined &&
    patch.primary_tracker_domain !== existing.primary_tracker_domain
  ) {
    next.primary_tracker_domain = patch.primary_tracker_domain;
    changed = true;
  }

  return changed ? next : existing;
}

/**
 * Pure monotonic `rid` reducer: updates ONLY changed/added/removed entries in `byId`,
 * preserving identical `TorrentView` object references (`===`) for all untouched siblings.
 *
 * A chunked update is atomic for resume purposes: `state.resume` commits its `rid` only when
 * the final in-sequence chunk has been applied, and a continuation chunk whose predecessors
 * were not applied is dropped rather than merged into a list it does not belong to.
 */
export function applyDeltaPacket(state: DeltaSyncState, packet: DeltaSyncPacket): DeltaSyncState {
  const isContinuationChunk = (packet.chunk_total ?? 1) > 1 && (packet.chunk_index ?? 0) > 0;
  if (
    !packet.full_update &&
    !isContinuationChunk &&
    packet.rid <= state.rid &&
    state.hasInitialSnapshot
  ) {
    return state;
  }

  const step = advanceDeltaResume(state.resume, packet);
  if (!step.accept) {
    return step.state === state.resume ? state : { ...state, resume: step.state };
  }
  const resume = step.state;

  const incomingTorrents = packet.torrents ?? [];
  const incomingPatches = packet.patches ?? [];
  const removedIds = packet.removed ?? [];

  if (packet.full_update) {
    if (
      state.hasInitialSnapshot &&
      (packet.chunk_total ?? 1) <= 1 &&
      incomingTorrents.length === state.byId.size
    ) {
      let allMatch = true;
      const seenIds = new Set<number>();
      for (const item of incomingTorrents) {
        const prev = state.byId.get(item.id);
        if (!prev || seenIds.has(item.id) || !areTorrentViewsEqual(prev, item)) {
          allMatch = false;
          break;
        }
        seenIds.add(item.id);
      }
      if (allMatch && seenIds.size === state.byId.size) {
        return {
          rid: packet.rid,
          byId: state.byId,
          orderedIds: state.orderedIds,
          stats: packet.server_stats,
          hasInitialSnapshot: true,
          resume,
        };
      }
    }
    const nextById = new Map<number, TorrentView>();
    const nextIds: number[] = [];
    for (const item of incomingTorrents) {
      const prev = state.byId.get(item.id);
      const retained = prev && areTorrentViewsEqual(prev, item) ? prev : item;
      nextById.set(item.id, retained);
      nextIds.push(item.id);
    }
    nextIds.sort((a, b) => a - b);
    return {
      rid: packet.rid,
      byId: nextById,
      orderedIds: nextIds,
      stats: packet.server_stats,
      hasInitialSnapshot: true,
      resume,
    };
  }

  let nextById: Map<number, TorrentView> | null = null;
  const ensureMutableMap = (): Map<number, TorrentView> => {
    if (!nextById) {
      nextById = new Map(state.byId);
    }
    return nextById;
  };
  let keysChanged = false;

  for (const id of removedIds) {
    const mapRef = nextById ?? state.byId;
    if (mapRef.has(id)) {
      ensureMutableMap().delete(id);
      keysChanged = true;
    }
  }

  for (const item of incomingTorrents) {
    const mapRef = nextById ?? state.byId;
    const prev = mapRef.get(item.id);
    if (!prev) {
      keysChanged = true;
      ensureMutableMap().set(item.id, item);
    } else if (!areTorrentViewsEqual(prev, item)) {
      ensureMutableMap().set(item.id, item);
    }
  }

  for (const patch of incomingPatches) {
    const mapRef = nextById ?? state.byId;
    const prev = mapRef.get(patch.id);
    if (prev) {
      const patched = applyTorrentPatch(prev, patch);
      if (patched !== prev) {
        ensureMutableMap().set(patch.id, patched);
      }
    }
  }

  const finalById = nextById ?? state.byId;
  let nextOrderedIds = state.orderedIds;
  if (keysChanged) {
    nextOrderedIds = Array.from(finalById.keys()).sort((a, b) => a - b);
  }

  return {
    rid: packet.rid,
    byId: finalById,
    orderedIds: nextOrderedIds,
    stats: packet.server_stats,
    hasInitialSnapshot: true,
    resume,
  };
}

/**
 * Filters torrents by UI state and search query, then sorts using pre-normalized case keys.
 */
export function filterAndSortTorrents(
  byId: Map<number, TorrentView>,
  orderedIds: number[],
  filter: TorrentFilter,
  search: string,
  sort: TorrentSortField,
  descending: boolean,
): TorrentView[] {
  const needle = search.trim().toLowerCase();
  const matched: TorrentView[] = [];

  for (const id of orderedIds) {
    const t = byId.get(id);
    if (!t) continue;

    let stateOk = true;
    switch (filter) {
      case "all":
        stateOk = true;
        break;
      case "active":
        stateOk = !t.paused;
        break;
      case "downloading":
        stateOk = !t.paused && !t.is_finished && !t.is_seeding;
        break;
      case "seeding":
        stateOk = !t.paused && t.is_seeding;
        break;
      case "paused":
        stateOk = t.paused;
        break;
      case "completed":
        stateOk = t.is_finished || t.is_seeding;
        break;
      case "unregistered":
        stateOk = t.has_unregistered_tracker === true;
        break;
    }
    if (!stateOk) continue;

    if (needle) {
      const keys = getNormalizedKeys(t);
      const inName = keys.lowerName.includes(needle);
      const inV1 = keys.lowerV1.includes(needle);
      const inV2 = keys.lowerV2 ? keys.lowerV2.includes(needle) : false;
      if (!inName && !inV1 && !inV2) continue;
    }

    matched.push(t);
  }

  if (sort === "id" && !descending) {
    // Already ordered by ascending id via `orderedIds`.
    return matched;
  }

  if (sort === "name") {
    const keyed: Array<[string, TorrentView]> = matched.map((t) => [
      getNormalizedKeys(t).lowerName,
      t,
    ]);
    keyed.sort(([aKey, a], [bKey, b]) => {
      const cmp = aKey < bKey ? -1 : aKey > bKey ? 1 : a.id - b.id;
      return descending ? -cmp : cmp;
    });
    return keyed.map(([, t]) => t);
  }

  matched.sort((a, b) => {
    let cmp = 0;
    switch (sort) {
      case "id":
        cmp = a.id - b.id;
        break;
      case "size":
        cmp = a.total_size - b.total_size || a.id - b.id;
        break;
      case "progress":
        cmp = a.progress_ppm - b.progress_ppm || a.id - b.id;
        break;
      case "left_bytes":
        cmp = a.left_bytes - b.left_bytes || a.id - b.id;
        break;
      case "downloaded":
        cmp = a.downloaded_delta - b.downloaded_delta || a.id - b.id;
        break;
      case "uploaded":
        cmp = a.uploaded_delta - b.uploaded_delta || a.id - b.id;
        break;
      case "peers":
        cmp = a.connected_peers - b.connected_peers || a.id - b.id;
        break;
    }
    return descending ? -cmp : cmp;
  });

  return matched;
}
