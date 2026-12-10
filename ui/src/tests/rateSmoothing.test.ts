import { act, renderHook } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  applyDeltaPacket,
  createEmptyDeltaState,
  EMPTY_SERVER_STATS,
} from "../state/deltaStore";
import { useTorrentSync } from "../state/useTorrentSync";
import type { DeltaSyncPacket } from "../types/api";
import { makeSyntheticTorrent, MockControlTransport } from "./mockTransport";

describe("rate and ETA smoothing", () => {
  beforeEach(() => {
    vi.useFakeTimers();
    vi.setSystemTime(new Date("2026-01-01T00:00:00Z"));
  });

  afterEach(() => {
    vi.useRealTimers();
  });

  it("applies download_rate_bps, upload_rate_bps, eta_secs, and eta_cleared in delta patches", () => {
    let state = applyDeltaPacket(createEmptyDeltaState(), {
      rid: 1,
      full_update: true,
      removed: [],
      torrents: [
        makeSyntheticTorrent(1, {
          paused: false,
          is_finished: false,
          is_seeding: false,
          ui_state: "downloading",
          left_bytes: 10_000_000,
          download_rate_bps: 1_000_000,
          upload_rate_bps: 250_000,
          eta_secs: 10,
        }),
      ],
      server_stats: { ...EMPTY_SERVER_STATS, rid: 1 },
    });

    state = applyDeltaPacket(state, {
      rid: 2,
      full_update: false,
      removed: [],
      patches: [
        {
          id: 1,
          download_rate_bps: 2_000_000,
          upload_rate_bps: 500_000,
          eta_secs: 5,
        },
      ],
      server_stats: { ...EMPTY_SERVER_STATS, rid: 2 },
    });

    expect(state.byId.get(1)?.download_rate_bps).toBe(2_000_000);
    expect(state.byId.get(1)?.upload_rate_bps).toBe(500_000);
    expect(state.byId.get(1)?.eta_secs).toBe(5);

    state = applyDeltaPacket(state, {
      rid: 3,
      full_update: false,
      removed: [],
      patches: [
        {
          id: 1,
          download_rate_bps: 0,
          eta_cleared: true,
        },
      ],
      server_stats: { ...EMPTY_SERVER_STATS, rid: 3 },
    });

    expect(state.byId.get(1)?.download_rate_bps).toBe(0);
    expect(state.byId.get(1)?.eta_secs).toBeNull();
  });

  it("clears cached download rate when backend reports 0 B/s and throttles fallback sampling to 1 Hz", () => {
    let emitPacket: ((pkt: DeltaSyncPacket) => void) | null = null;
    const transport = new MockControlTransport();
    transport.subscribeDeltaSync = (_sinceRid, onPacket, onState) => {
      emitPacket = onPacket;
      onState?.("connected");
      return () => {
        emitPacket = null;
      };
    };

    const { result } = renderHook(() =>
      useTorrentSync({
        transport,
        enabled: true,
        filter: "all",
        search: "",
        sort: "id",
        desc: false,
        serverPaged: false,
        offset: 0,
        limit: 50,
      }),
    );

    act(() => {
      emitPacket?.({
        rid: 1,
        full_update: true,
        removed: [],
        torrents: [
          makeSyntheticTorrent(1, {
            paused: false,
            is_finished: false,
            is_seeding: false,
            ui_state: "downloading",
            downloaded_delta: 0,
            download_rate_bps: 1_500_000,
          }),
          makeSyntheticTorrent(2, {
            paused: false,
            is_finished: false,
            is_seeding: false,
            ui_state: "downloading",
            downloaded_delta: 0,
            download_rate_bps: undefined,
          }),
        ],
        server_stats: { ...EMPTY_SERVER_STATS, rid: 1 },
      });
    });

    expect(result.current.downloadRatesById.get(1)).toBe(1_500_000);
    expect(result.current.downloadRatesById.get(2)).toBeUndefined();

    // Sub-second 250ms numeric telemetry updates are held until the 1 Hz tick boundary.
    act(() => {
      vi.advanceTimersByTime(250);
      emitPacket?.({
        rid: 2,
        full_update: false,
        removed: [],
        patches: [
          { id: 1, download_rate_bps: 0 },
          { id: 2, downloaded_delta: 500_000 },
        ],
        server_stats: { ...EMPTY_SERVER_STATS, rid: 2 },
      });
    });

    expect(result.current.downloadRatesById.get(1)).toBe(1_500_000);
    expect(result.current.downloadRatesById.get(2)).toBeUndefined();

    // Advancing to the 1 Hz boundary flushes both queued patches together in one synchronized tick.
    act(() => {
      vi.advanceTimersByTime(750);
    });

    expect(result.current.downloadRatesById.get(1)).toBeUndefined();
    expect(result.current.downloadRatesById.get(2)).toBe(500_000);

    // Next 1 Hz telemetry arrival computes EWMA cleanly across the 1s boundary.
    act(() => {
      vi.advanceTimersByTime(1_000);
      emitPacket?.({
        rid: 3,
        full_update: false,
        removed: [],
        patches: [{ id: 2, downloaded_delta: 1_500_000 }],
        server_stats: { ...EMPTY_SERVER_STATS, rid: 3 },
      });
    });

    const fallbackRate = result.current.downloadRatesById.get(2) ?? 0;
    expect(fallbackRate).toBe(Math.round(0.35 * 1_000_000 + 0.65 * 500_000));
  });

  it("coalesces all numeric telemetry counters to 1 Hz while flushing structural transitions immediately", () => {
    let emitPacket: ((pkt: DeltaSyncPacket) => void) | null = null;
    const transport = new MockControlTransport();
    transport.subscribeDeltaSync = (_sinceRid, onPacket, onState) => {
      emitPacket = onPacket;
      onState?.("connected");
      return () => {
        emitPacket = null;
      };
    };

    const { result } = renderHook(() =>
      useTorrentSync({
        transport,
        enabled: true,
        filter: "all",
        search: "",
        sort: "id",
        desc: false,
        serverPaged: false,
        offset: 0,
        limit: 50,
      }),
    );

    act(() => {
      emitPacket?.({
        rid: 1,
        full_update: true,
        removed: [],
        torrents: [
          makeSyntheticTorrent(1, {
            paused: false,
            is_finished: false,
            is_seeding: false,
            ui_state: "downloading",
            total_size: 10_000_000,
            left_bytes: 9_000_000,
            progress_ppm: 100_000,
            downloaded_delta: 1_000_000,
            uploaded_delta: 100_000,
            connected_peers: 3,
            known_peers: 10,
            encrypted_peers: 2,
            num_have: 10,
            num_flushed: 10,
            download_rate_bps: 1_000_000,
            eta_secs: 9,
          }),
        ],
        server_stats: { ...EMPTY_SERVER_STATS, rid: 1, total_torrents: 1, active_torrents: 1, connected_peers: 3 },
      });
    });

    // Send 3 sub-second pure telemetry patches at 250ms, 500ms, 750ms.
    for (const [step, progress] of [
      [1, 150_000],
      [2, 200_000],
      [3, 250_000],
    ] as const) {
      act(() => {
        vi.advanceTimersByTime(250);
        emitPacket?.({
          rid: step + 1,
          full_update: false,
          removed: [],
          patches: [
            {
              id: 1,
              progress_ppm: progress,
              left_bytes: 10_000_000 - step * 500_000,
              downloaded_delta: 1_000_000 + step * 500_000,
              uploaded_delta: 100_000 + step * 50_000,
              connected_peers: 3 + step,
              known_peers: 10 + step,
              encrypted_peers: 2 + step,
              num_have: 10 + step,
              num_flushed: 10 + step,
              download_rate_bps: 1_000_000 + step * 200_000,
              eta_secs: 9 - step,
            },
          ],
          server_stats: {
            ...EMPTY_SERVER_STATS,
            rid: step + 1,
            total_torrents: 1,
            active_torrents: 1,
            connected_peers: 3 + step,
          },
        });
      });

      // Visible UI values remain locked at rid=1 until 1,000 ms elapses.
      const shown = result.current.deltaState.byId.get(1);
      expect(shown?.progress_ppm).toBe(100_000);
      expect(shown?.left_bytes).toBe(9_000_000);
      expect(shown?.downloaded_delta).toBe(1_000_000);
      expect(shown?.connected_peers).toBe(3);
      expect(shown?.num_have).toBe(10);
      expect(result.current.deltaState.stats.connected_peers).toBe(3);
      expect(result.current.downloadRatesById.get(1)).toBe(1_000_000);
    }

    // At t = 1,000 ms, all counters flush together cleanly with the latest accumulated values.
    act(() => {
      vi.advanceTimersByTime(250);
    });

    const synced = result.current.deltaState.byId.get(1);
    expect(synced?.progress_ppm).toBe(250_000);
    expect(synced?.left_bytes).toBe(8_500_000);
    expect(synced?.downloaded_delta).toBe(2_500_000);
    expect(synced?.uploaded_delta).toBe(250_000);
    expect(synced?.connected_peers).toBe(6);
    expect(synced?.known_peers).toBe(13);
    expect(synced?.encrypted_peers).toBe(5);
    expect(synced?.num_have).toBe(13);
    expect(synced?.num_flushed).toBe(13);
    expect(synced?.eta_secs).toBe(6);
    expect(result.current.deltaState.stats.connected_peers).toBe(6);
    expect(result.current.downloadRatesById.get(1)).toBe(1_600_000);

    // Structural transition (paused=true) at t = 1,250 ms flushes immediately without waiting 750ms.
    act(() => {
      vi.advanceTimersByTime(250);
      emitPacket?.({
        rid: 5,
        full_update: false,
        removed: [],
        patches: [
          {
            id: 1,
            paused: true,
            ui_state: "paused",
            download_rate_bps: 0,
            eta_cleared: true,
          },
        ],
        server_stats: {
          ...EMPTY_SERVER_STATS,
          rid: 5,
          total_torrents: 1,
          active_torrents: 0,
          paused_torrents: 1,
          connected_peers: 0,
        },
      });
    });

    const paused = result.current.deltaState.byId.get(1);
    expect(paused?.paused).toBe(true);
    expect(paused?.ui_state).toBe("paused");
    expect(paused?.eta_secs).toBeNull();
    expect(result.current.downloadRatesById.get(1)).toBeUndefined();
  });
});
