import { act, renderHook } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import {
  applyDeltaPacket,
  createEmptyDeltaState,
  EMPTY_SERVER_STATS,
  filterAndSortTorrents,
} from "../state/deltaStore";
import { useTorrentSync } from "../state/useTorrentSync";
import type { ControlTransport } from "../transport/ControlTransport";
import type { DeltaSyncPacket, TorrentView } from "../types/api";

function makeSyntheticTorrents(count: number): TorrentView[] {
  const prefixes = ["Ubuntu Desktop", "Debian Netinst", "Fedora Workstation", "Arch Linux", "Alpine ISO"];
  const list: TorrentView[] = [];
  for (let i = 0; i < count; i += 1) {
    const id = i + 1;
    const prefix = prefixes[i % prefixes.length];
    const hex = id.toString(16).padStart(8, "0");
    list.push({
      id,
      generation: 1,
      name: `${prefix} 24.${(i % 12).toString().padStart(2, "0")}-${(count - i).toString().padStart(5, "0")}.iso`,
      info_hash_v1: `${hex}${"a".repeat(32)}`,
      info_hash_v2: null,
      save_path: "/downloads",
      ui_state: i % 5 === 0 ? "seeding" : i % 7 === 0 ? "paused" : "downloading",
      is_private: i % 2 === 0,
      paused: i % 7 === 0,
      metadata_known: true,
      is_finished: i % 5 === 0,
      is_seeding: i % 5 === 0,
      progress_ppm: (i * 97) % 1_000_001,
      num_pieces: 1000,
      num_have: (i * 97) % 1000,
      num_flushed: (i * 97) % 1000,
      total_size: 1_000_000_000 + i * 4096,
      left_bytes: 500_000_000,
      uploaded_delta: i * 1024,
      downloaded_delta: i * 2048,
      connected_peers: i % 64,
      known_peers: (i % 128) + 10,
      banned_peers: 0,
      download_rate_bps: i % 7 === 0 ? 0 : 1_000_000 + i,
      upload_rate_bps: i % 7 === 0 ? 0 : 250_000 + i,
    });
  }
  return list;
}

describe("PERF-07 10,000-row delta & sort/filter benchmark", () => {
  it("measures 10k-row deltaStore snapshot, 100 incremental deltas, and sort/filter latency", () => {
    const torrents = makeSyntheticTorrents(10_000);
    const snapshot: DeltaSyncPacket = {
      rid: 1,
      full_update: true,
      removed: [],
      torrents,
      server_stats: { ...EMPTY_SERVER_STATS, rid: 1, total_torrents: 10_000 },
    };

    const t0 = performance.now();
    let state = applyDeltaPacket(createEmptyDeltaState(), snapshot);
    const tSnapshotMs = performance.now() - t0;

    const t1 = performance.now();
    for (let tick = 0; tick < 100; tick += 1) {
      const rid = tick + 2;
      const patches = [];
      for (let p = 0; p < 25; p += 1) {
        const id = ((tick * 25 + p) % 10_000) + 1;
        patches.push({
          id,
          downloaded_delta: (tick + 1) * 65_536 + p,
          progress_ppm: Math.min(1_000_000, (rid * 1_000) % 1_000_001),
          connected_peers: (rid + p) % 80,
        });
      }
      state = applyDeltaPacket(state, {
        rid,
        full_update: false,
        removed: [],
        patches,
        server_stats: { ...EMPTY_SERVER_STATS, rid, total_torrents: 10_000 },
      });
    }
    const tDeltaMs = performance.now() - t1;

    const t2 = performance.now();
    let visibleNameCount = 0;
    let visibleFilterCount = 0;
    for (let round = 0; round < 5; round += 1) {
      visibleNameCount = filterAndSortTorrents(
        state.byId,
        state.orderedIds,
        "all",
        "",
        "name",
        round % 2 === 1,
      ).length;
      visibleFilterCount = filterAndSortTorrents(
        state.byId,
        state.orderedIds,
        "active",
        "ubuntu",
        "name",
        false,
      ).length;
    }
    const tSortFilterMs = performance.now() - t2;

    console.info(
      `[PERF-07 deltaStore 10k] snapshot_ms=${tSnapshotMs.toFixed(2)} delta_100x25_ms=${tDeltaMs.toFixed(2)} sort_filter_5x_ms=${tSortFilterMs.toFixed(2)}`,
    );

    expect(state.byId.size).toBe(10_000);
    expect(visibleNameCount).toBe(10_000);
    expect(visibleFilterCount).toBe(1714);
  });

  it("measures useTorrentSync 10k-row initial snapshot + 25 delta ticks with name sorting", () => {
    const torrents = makeSyntheticTorrents(10_000);
    let pushPacket: ((pkt: DeltaSyncPacket) => void) | null = null;
    const stubTransport = {
      mode: "https",
      subscribeDeltaSync: (_sinceRid: number, onPacket: (pkt: DeltaSyncPacket) => void) => {
        pushPacket = onPacket;
        return () => {
          pushPacket = null;
        };
      },
    } as unknown as ControlTransport;

    const { result } = renderHook(() =>
      useTorrentSync({
        transport: stubTransport,
        enabled: true,
        filter: "all",
        search: "",
        sort: "name",
        desc: false,
        serverPaged: false,
        offset: 0,
        limit: 100,
      }),
    );

    act(() => {
      pushPacket?.({
        rid: 1,
        full_update: true,
        removed: [],
        torrents,
        server_stats: { ...EMPTY_SERVER_STATS, rid: 1, total_torrents: 10_000 },
      });
    });

    const tHookStart = performance.now();
    for (let tick = 0; tick < 25; tick += 1) {
      act(() => {
        const rid = tick + 2;
        const patches = [];
        for (let p = 0; p < 20; p += 1) {
          const id = ((tick * 20 + p) % 10_000) + 1;
          patches.push({
            id,
            downloaded_delta: (tick + 1) * 131_072 + p,
            uploaded_delta: (tick + 1) * 32_768 + p,
            download_rate_bps: 1_500_000 + p,
          });
        }
        pushPacket?.({
          rid,
          full_update: false,
          removed: [],
          patches,
          server_stats: { ...EMPTY_SERVER_STATS, rid, total_torrents: 10_000 },
        });
      });
    }
    const tHook25TicksMs = performance.now() - tHookStart;

    console.info(`[PERF-07 useTorrentSync 10k] ticks_25x20_ms=${tHook25TicksMs.toFixed(2)}`);

    expect(result.current.visibleTorrents.length).toBe(10_000);
  });
});
