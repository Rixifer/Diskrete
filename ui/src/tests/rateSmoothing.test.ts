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

    // Sub-second 250ms delta does not spike fallback torrent #2; backend zero clears #1.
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

    expect(result.current.downloadRatesById.get(1)).toBeUndefined();
    expect(result.current.downloadRatesById.get(2)).toBeUndefined();

    // Once >= 1 second elapses, fallback computes EWMA rate cleanly on a 1 Hz boundary.
    act(() => {
      vi.advanceTimersByTime(800);
      emitPacket?.({
        rid: 3,
        full_update: false,
        removed: [],
        patches: [{ id: 2, downloaded_delta: 1_050_000 }],
        server_stats: { ...EMPTY_SERVER_STATS, rid: 3 },
      });
    });

    const fallbackRate = result.current.downloadRatesById.get(2) ?? 0;
    expect(fallbackRate).toBe(1_000_000);
  });
});
