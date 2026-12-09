import { act, renderHook } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  applyDeltaPacket,
  createEmptyDeltaState,
  deltaStateResumeRid,
  EMPTY_SERVER_STATS,
  type DeltaSyncState,
} from "../state/deltaStore";
import { useTorrentSync } from "../state/useTorrentSync";
import type { ControlTransport } from "../transport/ControlTransport";
import {
  advanceDeltaResume,
  createDeltaResumeState,
  deltaResumeRid,
  interruptDeltaResume,
} from "../transport/deltaResume";
import { HttpControlTransport } from "../transport/HttpControlTransport";
import type { DeltaSyncPacket, TorrentView } from "../types/api";
import { makeSyntheticTorrent } from "./mockTransport";

/** Minimal in-memory stand-in for the browser WebSocket the transport drives. */
class FakeSocket {
  onopen: (() => void) | null = null;
  onmessage: ((ev: MessageEvent) => void) | null = null;
  onerror: (() => void) | null = null;
  onclose: (() => void) | null = null;
  closed = false;

  constructor(readonly url: string) {}

  open(): void {
    this.onopen?.();
  }

  deliver(packet: DeltaSyncPacket): void {
    this.onmessage?.({ data: JSON.stringify(packet) } as MessageEvent);
  }

  /** The peer (or the network) ends the connection. */
  drop(): void {
    if (this.closed) return;
    this.closed = true;
    this.onclose?.();
  }

  close(): void {
    this.drop();
  }
}

function sinceRidOf(url: string): string | null {
  return new URL(url).searchParams.get("since_rid");
}

function packet(
  rid: number,
  torrents: TorrentView[],
  opts: { full?: boolean; chunk?: [index: number, total: number]; removed?: number[] } = {},
): DeltaSyncPacket {
  const pkt: DeltaSyncPacket = {
    rid,
    full_update: opts.full ?? false,
    removed: opts.removed ?? [],
    torrents,
    patches: [],
    server_stats: { ...EMPTY_SERVER_STATS, rid, total_torrents: torrents.length },
  };
  if (opts.chunk) {
    pkt.chunk_index = opts.chunk[0];
    pkt.chunk_total = opts.chunk[1];
  }
  return pkt;
}

/** The three chunks of one chunked `full_update` at `rid` (only chunk 0 carries `full_update`). */
function fullUpdateSeries(rid: number, ids: [number, number, number]): DeltaSyncPacket[] {
  return [
    packet(rid, [makeSyntheticTorrent(ids[0])], { full: true, chunk: [0, 3] }),
    packet(rid, [makeSyntheticTorrent(ids[1])], { chunk: [1, 3] }),
    packet(rid, [makeSyntheticTorrent(ids[2])], { chunk: [2, 3] }),
  ];
}

interface Harness {
  sockets: FakeSocket[];
  state: () => DeltaSyncState;
  unsubscribe: () => void;
}

/** Wires an `HttpControlTransport` subscription into the delta store, as `useTorrentSync` does. */
function subscribe(sinceRid: number, initial: DeltaSyncState = createEmptyDeltaState()): Harness {
  const sockets: FakeSocket[] = [];
  let state = initial;
  const transport = new HttpControlTransport({
    baseUrl: "https://daemon.example.test",
    webSocketFactory: (url) => {
      const socket = new FakeSocket(url);
      sockets.push(socket);
      return socket as unknown as WebSocket;
    },
  });
  const unsubscribe = transport.subscribeDeltaSync(sinceRid, (pkt) => {
    state = applyDeltaPacket(state, pkt);
  });
  return { sockets, state: () => state, unsubscribe };
}

/** Drops the live socket and runs the reconnect timer; returns the socket of the new attempt. */
function dropAndReconnect(h: Harness): FakeSocket {
  const before = h.sockets.length;
  h.sockets[before - 1]?.drop();
  vi.advanceTimersByTime(10_000);
  expect(h.sockets.length).toBe(before + 1);
  const next = h.sockets[before];
  if (!next) throw new Error("no reconnect attempt was made");
  next.open();
  return next;
}

describe("PR-2.19 chunked delta sync is atomic for rid", () => {
  beforeEach(() => {
    vi.useFakeTimers();
  });

  afterEach(() => {
    vi.useRealTimers();
  });

  it("advances the resume rid once, at the end, when every chunk is delivered", () => {
    const h = subscribe(0);
    const first = h.sockets[0];
    if (!first) throw new Error("no initial connection");
    expect(sinceRidOf(first.url)).toBe("0");
    first.open();

    const [c0, c1, c2] = fullUpdateSeries(9, [1, 2, 3]);
    if (!c0 || !c1 || !c2) throw new Error("series fixture");

    first.deliver(c0);
    expect(h.state().orderedIds).toEqual([1]);
    expect(h.state().resume.committedRid).toBe(0);
    expect(deltaStateResumeRid(h.state())).toBe(0);

    first.deliver(c1);
    expect(h.state().orderedIds).toEqual([1, 2]);
    expect(h.state().resume.committedRid).toBe(0);
    expect(deltaStateResumeRid(h.state())).toBe(0);

    first.deliver(c2);
    expect(h.state().orderedIds).toEqual([1, 2, 3]);
    expect(h.state().resume.committedRid).toBe(9);
    expect(deltaStateResumeRid(h.state())).toBe(9);

    // The transport agrees: a reconnect after the complete series resumes from rid 9.
    const second = dropAndReconnect(h);
    expect(sinceRidOf(second.url)).toBe("9");
    h.unsubscribe();
  });

  it("reconnects with since_rid=0 after a drop mid-series and ends with the complete list", () => {
    const h = subscribe(0);
    const first = h.sockets[0];
    if (!first) throw new Error("no initial connection");
    first.open();

    const [c0] = fullUpdateSeries(9, [1, 2, 3]);
    if (!c0) throw new Error("series fixture");
    first.deliver(c0);
    // Only a third of revision 9 arrived before the connection died.
    expect(h.state().rid).toBe(9);
    expect(h.state().orderedIds).toEqual([1]);

    const second = dropAndReconnect(h);
    // The old code resumed from `since_rid=9`, got an empty "up to date" reply, and kept a
    // list that was missing torrents 2 and 3 forever.
    expect(sinceRidOf(second.url)).toBe("0");
    expect(deltaStateResumeRid(h.state())).toBe(0);

    for (const chunk of fullUpdateSeries(9, [1, 2, 3])) {
      second.deliver(chunk);
    }
    expect(h.state().orderedIds).toEqual([1, 2, 3]);
    expect(deltaStateResumeRid(h.state())).toBe(9);

    const third = dropAndReconnect(h);
    expect(sinceRidOf(third.url)).toBe("9");
    h.unsubscribe();
  });

  it("does not resume from the pre-series rid when a chunked delta is cut short", () => {
    let seeded = createEmptyDeltaState();
    seeded = applyDeltaPacket(seeded, packet(5, [makeSyntheticTorrent(1)], { full: true }));
    expect(deltaStateResumeRid(seeded)).toBe(5);

    const h = subscribe(5, seeded);
    const first = h.sockets[0];
    if (!first) throw new Error("no initial connection");
    expect(sinceRidOf(first.url)).toBe("5");
    first.open();

    // Chunk 0 of a two-chunk (non-full) delta removes #1 and adds #2; chunk 1 never arrives.
    first.deliver(packet(8, [makeSyntheticTorrent(2)], { chunk: [0, 2], removed: [1] }));
    expect(h.state().orderedIds).toEqual([2]);
    expect(h.state().resume.committedRid).toBe(5);

    const second = dropAndReconnect(h);
    expect(sinceRidOf(second.url)).toBe("0");

    // A later complete delta does not make a half-applied list trustworthy again ...
    second.deliver(packet(10, [makeSyntheticTorrent(4)]));
    expect(deltaStateResumeRid(h.state())).toBe(0);
    const third = dropAndReconnect(h);
    expect(sinceRidOf(third.url)).toBe("0");

    // ... only a complete full update does.
    third.deliver(
      packet(11, [makeSyntheticTorrent(2), makeSyntheticTorrent(3), makeSyntheticTorrent(4)], {
        full: true,
      }),
    );
    expect(h.state().orderedIds).toEqual([2, 3, 4]);
    expect(deltaStateResumeRid(h.state())).toBe(11);
    const fourth = dropAndReconnect(h);
    expect(sinceRidOf(fourth.url)).toBe("11");
    h.unsubscribe();
  });

  it("drops a continuation chunk whose predecessors were never applied", () => {
    let state = createEmptyDeltaState();
    state = applyDeltaPacket(state, packet(5, [makeSyntheticTorrent(1)], { full: true }));
    const before = state;

    // Chunk 1 of 3 at rid 9 without chunk 0: the old reducer applied it as an ordinary delta
    // and moved to rid 9, so the missing chunk was never requested again.
    state = applyDeltaPacket(state, packet(9, [makeSyntheticTorrent(7)], { chunk: [1, 3] }));
    expect(state.byId).toBe(before.byId);
    expect(state.orderedIds).toEqual([1]);
    expect(state.rid).toBe(5);
    expect(deltaStateResumeRid(state)).toBe(0);

    // An out-of-sequence chunk inside a live series abandons that series too.
    let skipped = applyDeltaPacket(
      before,
      packet(9, [makeSyntheticTorrent(2)], { full: true, chunk: [0, 3] }),
    );
    skipped = applyDeltaPacket(skipped, packet(9, [makeSyntheticTorrent(4)], { chunk: [2, 3] }));
    expect(skipped.orderedIds).toEqual([2]);
    expect(deltaStateResumeRid(skipped)).toBe(0);

    // A replayed chunk of an already complete revision is ignored without flagging anything.
    const replayed = applyDeltaPacket(before, packet(5, [makeSyntheticTorrent(8)], { chunk: [1, 2] }));
    expect(replayed).toBe(before);
    expect(deltaStateResumeRid(replayed)).toBe(5);
  });

  it("tracks the resume rid by the same rules as the Rust desktop bridge", () => {
    let resume = createDeltaResumeState(4);
    expect(deltaResumeRid(resume)).toBe(4);

    // Unchunked packets commit immediately; a stale one never moves the rid backwards.
    resume = advanceDeltaResume(resume, packet(6, [])).state;
    expect(deltaResumeRid(resume)).toBe(6);
    const stale = advanceDeltaResume(resume, packet(3, []));
    expect(stale.state).toBe(resume);

    // A chunked (non-full) delta commits on its final chunk only.
    resume = advanceDeltaResume(resume, packet(8, [], { chunk: [0, 2] })).state;
    expect(deltaResumeRid(resume)).toBe(0);
    resume = advanceDeltaResume(resume, packet(8, [], { chunk: [1, 2] })).state;
    expect(deltaResumeRid(resume)).toBe(8);

    // A connection that ends between series changes nothing; one that ends mid-series does.
    expect(interruptDeltaResume(resume)).toBe(resume);
    resume = advanceDeltaResume(resume, packet(9, [], { chunk: [0, 2] })).state;
    resume = interruptDeltaResume(resume);
    expect(resume.series).toBeNull();
    expect(deltaResumeRid(resume)).toBe(0);

    // The orphaned second chunk must not be accepted on a later connection.
    const orphan = advanceDeltaResume(resume, packet(9, [], { chunk: [1, 2] }));
    expect(orphan.accept).toBe(false);
    expect(deltaResumeRid(orphan.state)).toBe(0);

    // A full update may legitimately carry a lower rid (daemon restart) and resets the point.
    resume = advanceDeltaResume(orphan.state, packet(2, [], { full: true })).state;
    expect(deltaResumeRid(resume)).toBe(2);
  });

  it("useTorrentSync resubscribes from the last completely applied rid", () => {
    vi.useRealTimers();
    const sinceRids: number[] = [];
    let pushPacket: ((pkt: DeltaSyncPacket) => void) | null = null;
    const stubTransport = {
      mode: "https",
      subscribeDeltaSync: (sinceRid: number, onPacket: (pkt: DeltaSyncPacket) => void) => {
        sinceRids.push(sinceRid);
        pushPacket = onPacket;
        return () => {
          pushPacket = null;
        };
      },
    } as unknown as ControlTransport;

    const { result, rerender } = renderHook(
      ({ enabled }: { enabled: boolean }) =>
        useTorrentSync({
          transport: stubTransport,
          enabled,
          filter: "all",
          search: "",
          sort: "id",
          desc: false,
          serverPaged: false,
          offset: 0,
          limit: 100,
        }),
      { initialProps: { enabled: true } },
    );
    expect(sinceRids).toEqual([0]);

    const [c0, c1, c2] = fullUpdateSeries(9, [1, 2, 3]);
    if (!c0 || !c1 || !c2) throw new Error("series fixture");

    act(() => {
      pushPacket?.(c0);
    });
    expect(result.current.deltaState.rid).toBe(9);

    // The subscription is torn down and re-created while the series is still incomplete.
    rerender({ enabled: false });
    rerender({ enabled: true });
    expect(sinceRids).toEqual([0, 0]);

    act(() => {
      pushPacket?.(c0);
      pushPacket?.(c1);
      pushPacket?.(c2);
    });
    expect(result.current.visibleTorrents.map((t) => t.id)).toEqual([1, 2, 3]);

    rerender({ enabled: false });
    rerender({ enabled: true });
    expect(sinceRids).toEqual([0, 0, 9]);
  });
});
