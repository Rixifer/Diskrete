import type { DeltaSyncPacket } from "../types/api";

/**
 * Tracks the `rid` a delta-sync reconnect may resume from.
 *
 * Every chunk of a chunked update carries the same `rid`, so "the last `rid` seen" is not
 * "the last `rid` fully applied": a stream cut after chunk 0 of 3 has delivered only part of
 * that revision. The resume `rid` therefore advances only on an unchunked packet or on the
 * final in-sequence chunk of a series. While a series is incomplete (or was abandoned) the only
 * safe resume point is `0`, which makes the daemon send a complete `full_update`.
 *
 * Mirrors `DeltaSyncResumeRid` in `crates/bt-app/src/desktop.rs`.
 */
export interface DeltaResumeState {
  /** Last revision that was delivered completely. */
  readonly committedRid: number;
  /** The chunk series currently in flight, if any. */
  readonly series: DeltaChunkSeries | null;
  /**
   * A chunk series was abandoned or arrived out of sequence: the receiver's list can only be
   * trusted again after a complete `full_update`.
   */
  readonly needsFullUpdate: boolean;
}

export interface DeltaChunkSeries {
  readonly rid: number;
  readonly nextIndex: number;
  readonly total: number;
  readonly isFullUpdate: boolean;
}

export interface DeltaResumeStep {
  readonly state: DeltaResumeState;
  /**
   * `false` for a continuation chunk that does not extend the series in flight (its
   * predecessors were never delivered, or it is a replay): the receiver must not apply it.
   */
  readonly accept: boolean;
}

/** Starts from `sinceRid`, the revision the subscriber says it has fully applied. */
export function createDeltaResumeState(sinceRid: number): DeltaResumeState {
  return {
    committedRid: Number.isFinite(sinceRid) ? Math.max(0, Math.floor(sinceRid)) : 0,
    series: null,
    needsFullUpdate: false,
  };
}

function chunkField(value: number | undefined, fallback: number): number {
  return typeof value === "number" && Number.isFinite(value) ? Math.floor(value) : fallback;
}

/** A complete non-full update never moves the resume point backwards; a full update resets it. */
function commitRid(prev: DeltaResumeState, rid: number, isFullUpdate: boolean): number {
  return isFullUpdate ? rid : Math.max(prev.committedRid, rid);
}

/** Records one packet in delivery order. Pure: returns `prev` itself when nothing changes. */
export function advanceDeltaResume(prev: DeltaResumeState, packet: DeltaSyncPacket): DeltaResumeStep {
  const rid = packet.rid;
  const isFullUpdate = packet.full_update === true;
  const total = chunkField(packet.chunk_total, 1);
  const index = chunkField(packet.chunk_index, 0);

  if (index < 0) {
    if (prev.series === null && prev.needsFullUpdate) {
      return { state: prev, accept: false };
    }
    return {
      state: { committedRid: prev.committedRid, series: null, needsFullUpdate: true },
      accept: false,
    };
  }

  if (total <= 1) {
    // Unchunked: complete on its own. It only repairs a previously broken list if it replaces
    // that list wholesale.
    const needsFullUpdate = isFullUpdate ? false : prev.needsFullUpdate || prev.series !== null;
    const committedRid = commitRid(prev, rid, isFullUpdate);
    if (
      prev.series === null &&
      prev.needsFullUpdate === needsFullUpdate &&
      prev.committedRid === committedRid
    ) {
      return { state: prev, accept: true };
    }
    return { state: { committedRid, series: null, needsFullUpdate }, accept: true };
  }

  if (index === 0) {
    return {
      state: {
        committedRid: prev.committedRid,
        series: { rid, nextIndex: 1, total, isFullUpdate },
        needsFullUpdate: prev.needsFullUpdate || prev.series !== null,
      },
      accept: true,
    };
  }

  const series = prev.series;
  if (series && series.rid === rid && series.total === total && series.nextIndex === index) {
    const nextIndex = index + 1;
    if (nextIndex >= total) {
      return {
        state: {
          committedRid: commitRid(prev, rid, series.isFullUpdate),
          series: null,
          needsFullUpdate: series.isFullUpdate ? false : prev.needsFullUpdate,
        },
        accept: true,
      };
    }
    return {
      state: { ...prev, series: { ...series, nextIndex } },
      accept: true,
    };
  }

  if (series === null && !prev.needsFullUpdate && rid <= prev.committedRid) {
    // Replay of a chunk from a revision that was already delivered completely.
    return { state: prev, accept: false };
  }

  // A continuation chunk without its predecessors.
  if (series === null && prev.needsFullUpdate) {
    return { state: prev, accept: false };
  }
  return {
    state: { committedRid: prev.committedRid, series: null, needsFullUpdate: true },
    accept: false,
  };
}

/**
 * The connection carrying the stream ended. A series cut short can never be completed by a
 * later connection, so it is abandoned.
 */
export function interruptDeltaResume(prev: DeltaResumeState): DeltaResumeState {
  if (prev.series === null) {
    return prev;
  }
  return { committedRid: prev.committedRid, series: null, needsFullUpdate: true };
}

/** The `since_rid` a new connection must ask for. */
export function deltaResumeRid(state: DeltaResumeState): number {
  return state.series !== null || state.needsFullUpdate ? 0 : state.committedRid;
}
