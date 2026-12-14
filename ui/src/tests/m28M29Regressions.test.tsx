import { act, fireEvent, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";
import App from "../App";
import { FirstRunWizard } from "../components/FirstRunWizard";
import { InspectorPanel } from "../components/InspectorPanel";
import { PrivacyStatusPill } from "../components/PrivacyStatusPill";
import { SwarmTelemetryCard } from "../components/SwarmTelemetryCard";
import { TorrentTable } from "../components/TorrentTable";
import * as filenameSafety from "../security/filenameSafety";
import { getRbacCapabilities } from "../security/rbac";
import { isSafeHttpOrRelativeUrl, sanitizeStreamUrl } from "../security/urlSafety";
import { applyDeltaPacket, createEmptyDeltaState, EMPTY_SERVER_STATS } from "../state/deltaStore";
import {
  commitSettingsDraft,
  createSettingsStoreState,
  updateSettingsDraft,
  validateSettingsDraft,
} from "../state/settingsStore";
import type { WsConnectionState } from "../transport/ControlTransport";
import { HttpControlTransport } from "../transport/HttpControlTransport";
import type { DeltaSyncPacket, FileInspectResponse, LocalScanResponse, StatusResponse } from "../types/api";
import { DEFAULT_APP_SETTINGS } from "../types/settings";
import { makeSyntheticTorrent, MockControlTransport } from "./mockTransport";

describe("M28 regressions: UI performance, stale async state, reconnect/watchdog", () => {
  it("TorrentTable auto-scrolls only when selectedTorrentId changes and preserves manual scroll across 1 Hz ticks", () => {
    const torrents = Array.from({ length: 50 }, (_, i) => makeSyntheticTorrent(i + 1));
    const caps = getRbacCapabilities("Admin");

    const { rerender } = render(
      <TorrentTable
        torrents={torrents}
        totalCount={50}
        selectedTorrentId={null}
        filter="all"
        search=""
        sort="id"
        desc={false}
        serverPaged={false}
        offset={0}
        limit={100}
        capabilities={caps}
        density="compact"
        onFilterChange={vi.fn()}
        onSearchChange={vi.fn()}
        onSortChange={vi.fn()}
        onDescToggle={vi.fn()}
        onServerPagedToggle={vi.fn()}
        onOffsetChange={vi.fn()}
        onSelectTorrent={vi.fn()}
        onPauseTorrent={vi.fn()}
        onResumeTorrent={vi.fn()}
        onRecheckTorrent={vi.fn()}
        onRemoveTorrent={vi.fn()}
      />,
    );

    const vp = screen.getByTestId("torrent-virtual-viewport");
    Object.defineProperty(vp, "clientHeight", { configurable: true, value: 200 });

    rerender(
      <TorrentTable
        torrents={torrents}
        totalCount={50}
        selectedTorrentId={40}
        filter="all"
        search=""
        sort="id"
        desc={false}
        serverPaged={false}
        offset={0}
        limit={100}
        capabilities={caps}
        density="compact"
        onFilterChange={vi.fn()}
        onSearchChange={vi.fn()}
        onSortChange={vi.fn()}
        onDescToggle={vi.fn()}
        onServerPagedToggle={vi.fn()}
        onOffsetChange={vi.fn()}
        onSelectTorrent={vi.fn()}
        onPauseTorrent={vi.fn()}
        onResumeTorrent={vi.fn()}
        onRecheckTorrent={vi.fn()}
        onRemoveTorrent={vi.fn()}
      />,
    );

    expect(vp.scrollTop).toBeGreaterThan(0);

    // User manually scrolls back to top.
    vp.scrollTop = 0;
    fireEvent.scroll(vp, { target: { scrollTop: 0 } });

    // Simulate a 1 Hz displayItems tick with updated rates while selectedTorrentId stays 40.
    const tickedTorrents = torrents.map((t) =>
      t.id === 40 ? { ...t, download_rate_bps: 250_000 } : t,
    );
    const dlRates = new Map<number, number>([[40, 250_000]]);
    rerender(
      <TorrentTable
        torrents={tickedTorrents}
        totalCount={50}
        downloadRatesById={dlRates}
        selectedTorrentId={40}
        filter="all"
        search=""
        sort="id"
        desc={false}
        serverPaged={false}
        offset={0}
        limit={100}
        capabilities={caps}
        density="compact"
        onFilterChange={vi.fn()}
        onSearchChange={vi.fn()}
        onSortChange={vi.fn()}
        onDescToggle={vi.fn()}
        onServerPagedToggle={vi.fn()}
        onOffsetChange={vi.fn()}
        onSelectTorrent={vi.fn()}
        onPauseTorrent={vi.fn()}
        onResumeTorrent={vi.fn()}
        onRecheckTorrent={vi.fn()}
        onRemoveTorrent={vi.fn()}
      />,
    );

    expect(vp.scrollTop).toBe(0);

    // Selecting a different torrent auto-scrolls again.
    rerender(
      <TorrentTable
        torrents={tickedTorrents}
        totalCount={50}
        downloadRatesById={dlRates}
        selectedTorrentId={45}
        filter="all"
        search=""
        sort="id"
        desc={false}
        serverPaged={false}
        offset={0}
        limit={100}
        capabilities={caps}
        density="compact"
        onFilterChange={vi.fn()}
        onSearchChange={vi.fn()}
        onSortChange={vi.fn()}
        onDescToggle={vi.fn()}
        onServerPagedToggle={vi.fn()}
        onOffsetChange={vi.fn()}
        onSelectTorrent={vi.fn()}
        onPauseTorrent={vi.fn()}
        onResumeTorrent={vi.fn()}
        onRecheckTorrent={vi.fn()}
        onRemoveTorrent={vi.fn()}
      />,
    );
    expect(vp.scrollTop).toBeGreaterThan(0);
  });

  it("SwarmTelemetryCard samples history strictly on the 1s interval without duplicate pushes on rate props", () => {
    vi.useFakeTimers();
    try {
      const { rerender } = render(
        <SwarmTelemetryCard
          downloadBps={1_000_000}
          uploadBps={0}
          totalDownloadedBytes={10_000}
          totalUploadedBytes={0}
          connectedPeers={5}
          downloadCapBps={10_000_000}
          uploadCapBps={10_000_000}
          altSpeedActive={false}
          wsState="connected"
        />,
      );

      fireEvent.click(screen.getByTestId("telemetry-mode-toggle"));
      const dlPathBefore = screen
        .getByTestId("swarm-60s-graph")
        .querySelector('path[stroke="#e5cb89"]')
        ?.getAttribute("d");
      expect(dlPathBefore).toBeTruthy();

      // Rapid rate updates within <1s must NOT push extra samples onto history.
      for (const rate of [2_000_000, 3_000_000, 5_000_000]) {
        rerender(
          <SwarmTelemetryCard
            downloadBps={rate}
            uploadBps={0}
            totalDownloadedBytes={10_000}
            totalUploadedBytes={0}
            connectedPeers={5}
            downloadCapBps={10_000_000}
            uploadCapBps={10_000_000}
            altSpeedActive={false}
            wsState="connected"
          />,
        );
      }

      const dlPathMidSecond = screen
        .getByTestId("swarm-60s-graph")
        .querySelector('path[stroke="#e5cb89"]')
        ?.getAttribute("d");
      expect(dlPathMidSecond).toBe(dlPathBefore);

      // Once 1s interval fires, the latest rate (5 MB/s) is sampled.
      act(() => {
        vi.advanceTimersByTime(1_000);
      });
      const dlPathAfterTick = screen
        .getByTestId("swarm-60s-graph")
        .querySelector('path[stroke="#e5cb89"]')
        ?.getAttribute("d");
      expect(dlPathAfterTick).not.toBe(dlPathBefore);
    } finally {
      vi.useRealTimers();
    }
  });

  it("deltaStore tracks paused_for_exit_change in patches/equality and avoids cloning byId on no-op frames", () => {
    const t1 = makeSyntheticTorrent(1, { paused_for_exit_change: false });
    let state = applyDeltaPacket(createEmptyDeltaState(), {
      rid: 1,
      full_update: true,
      removed: [],
      torrents: [t1],
      server_stats: { ...EMPTY_SERVER_STATS, rid: 1, total_torrents: 1 },
    });

    // Patch sets paused_for_exit_change = true.
    state = applyDeltaPacket(state, {
      rid: 2,
      full_update: false,
      removed: [],
      patches: [{ id: 1, paused_for_exit_change: true }],
      server_stats: { ...EMPTY_SERVER_STATS, rid: 2, total_torrents: 1 },
    });
    expect(state.byId.get(1)?.paused_for_exit_change).toBe(true);

    // No-op incremental patch preserves exact byId Map reference.
    const beforeNoopPatch = state.byId;
    state = applyDeltaPacket(state, {
      rid: 3,
      full_update: false,
      removed: [],
      patches: [{ id: 1, paused_for_exit_change: true }],
      server_stats: { ...EMPTY_SERVER_STATS, rid: 3, total_torrents: 1 },
    });
    expect(state.byId).toBe(beforeNoopPatch);

    // No-op full_update preserves exact byId Map & orderedIds reference.
    const t1Updated = { ...t1, paused_for_exit_change: true };
    const beforeNoopFull = state;
    state = applyDeltaPacket(state, {
      rid: 4,
      full_update: true,
      removed: [],
      torrents: [t1Updated],
      server_stats: { ...EMPTY_SERVER_STATS, rid: 4, total_torrents: 1 },
    });
    expect(state.byId).toBe(beforeNoopFull.byId);
    expect(state.orderedIds).toBe(beforeNoopFull.orderedIds);

    // Full_update toggling paused_for_exit_change back to false updates entry.
    state = applyDeltaPacket(state, {
      rid: 5,
      full_update: true,
      removed: [],
      torrents: [{ ...t1, paused_for_exit_change: false }],
      server_stats: { ...EMPTY_SERVER_STATS, rid: 5, total_torrents: 1 },
    });
    expect(state.byId.get(1)?.paused_for_exit_change).toBe(false);
  });

  it("InspectorPanel guards cross-torrent inspect/scan races, stabilizes safetyAnalysis memo, and cleans up resize listeners", async () => {
    const user = userEvent.setup();
    const t1 = makeSyntheticTorrent(1, { name: "Alpha.mkv", progress_ppm: 100_000 });
    const t2 = makeSyntheticTorrent(2, { name: "Beta.mkv", progress_ppm: 200_000 });

    const transport = new MockControlTransport({
      scope: "Admin",
      authenticated: true,
      torrents: [t1, t2],
      filesByTorrent: {
        1: {
          id: 1,
          name: "Alpha.mkv",
          total_size: 1024,
          piece_length: 16384,
          num_pieces: 1,
          sequential: false,
          metadata_known: true,
          header_pieces: [],
          files: [
            {
              file_index: 0,
              rel_path: "Alpha.mkv",
              start_offset: 0,
              length: 1024,
              is_pad: false,
              stream_url: "/api/v1/torrents/1/stream/0",
            },
          ],
        },
        2: {
          id: 2,
          name: "Beta.mkv",
          total_size: 2048,
          piece_length: 16384,
          num_pieces: 1,
          sequential: false,
          metadata_known: true,
          header_pieces: [],
          files: [
            {
              file_index: 0,
              rel_path: "Beta.mkv",
              start_offset: 0,
              length: 2048,
              is_pad: false,
              stream_url: "/api/v1/torrents/2/stream/0",
            },
          ],
        },
      },
    });

    let resolveInspect!: (v: FileInspectResponse) => void;
    let resolveScan!: (v: LocalScanResponse) => void;
    transport.inspectTorrentFile = vi.fn(
      () =>
        new Promise<FileInspectResponse>((res) => {
          resolveInspect = res;
        }),
    );
    transport.scanTorrentFile = vi.fn(
      () =>
        new Promise<LocalScanResponse>((res) => {
          resolveScan = res;
        }),
    );

    const analyzeSpy = vi.spyOn(filenameSafety, "analyzeTorrentSafety");
    const addSpy = vi.spyOn(window, "addEventListener");
    const removeSpy = vi.spyOn(window, "removeEventListener");

    try {
      const caps = getRbacCapabilities("Admin");
      const { rerender, unmount } = render(
        <InspectorPanel
          torrent={t1}
          transport={transport}
          capabilities={caps}
          localScannerName="Windows Defender"
          onPause={vi.fn()}
          onResume={vi.fn()}
          onRecheck={vi.fn()}
          onRemove={vi.fn()}
        />,
      );

      await waitFor(() => {
        expect(transport.getTorrentFilesSpy).toHaveBeenCalledWith(1);
      });
      const analyzeCountBeforeProgress = analyzeSpy.mock.calls.length;

      // 1 Hz progress tick on same torrent with unchanged name/files must NOT recompute safetyAnalysis.
      rerender(
        <InspectorPanel
          torrent={{ ...t1, progress_ppm: 500_000, downloaded_delta: 512 }}
          transport={transport}
          capabilities={caps}
          localScannerName="Windows Defender"
          onPause={vi.fn()}
          onResume={vi.fn()}
          onRecheck={vi.fn()}
          onRemove={vi.fn()}
        />,
      );
      expect(analyzeSpy.mock.calls.length).toBe(analyzeCountBeforeProgress);

      // Start inspect & scan on torrent #1.
      await user.click(screen.getByTestId("inspector-tab-files"));
      await user.click(screen.getByTestId("file-inspect-btn-0"));
      await user.click(screen.getByTestId("file-scan-btn-0"));

      // Switch to torrent #2 before #1's async inspect/scan settle.
      rerender(
        <InspectorPanel
          torrent={t2}
          transport={transport}
          capabilities={caps}
          localScannerName="Windows Defender"
          onPause={vi.fn()}
          onResume={vi.fn()}
          onRecheck={vi.fn()}
          onRemove={vi.fn()}
        />,
      );

      await waitFor(() => {
        expect(transport.getTorrentFilesSpy).toHaveBeenCalledWith(2);
      });

      // Resolve torrent #1's stale responses; they must be ignored for torrent #2.
      await act(async () => {
        resolveInspect({
          rel_path: "Alpha.mkv",
          exists: true,
          bytes_on_disk: 1024,
          sha256_hex: "deadbeef".repeat(8),
          magic_kind: "MKV",
        });
        resolveScan({
          rel_path: "Alpha.mkv",
          engine: "Windows Defender",
          bucket: "malware",
          threat_name: "Trojan.Test",
          summary: "Stale threat from torrent 1",
        });
        await Promise.resolve();
      });

      expect(screen.queryByText(/Stale threat from torrent 1/)).not.toBeInTheDocument();
      expect(screen.queryByText(/deadbeef/)).not.toBeInTheDocument();

      // Start pointer resize and unmount mid-drag; pointermove/pointerup listeners must be removed.
      fireEvent.pointerDown(screen.getByTestId("inspector-resize-handle"), { clientY: 200 });
      const addedMove = addSpy.mock.calls.filter(([t]) => t === "pointermove").length;
      const addedUp = addSpy.mock.calls.filter(([t]) => t === "pointerup").length;
      expect(addedMove).toBeGreaterThanOrEqual(1);
      expect(addedUp).toBeGreaterThanOrEqual(1);

      unmount();

      const removedMove = removeSpy.mock.calls.filter(([t]) => t === "pointermove").length;
      const removedUp = removeSpy.mock.calls.filter(([t]) => t === "pointerup").length;
      expect(removedMove).toBeGreaterThanOrEqual(addedMove);
      expect(removedUp).toBeGreaterThanOrEqual(addedUp);
    } finally {
      analyzeSpy.mockRestore();
      addSpy.mockRestore();
      removeSpy.mockRestore();
    }
  });

  it("HttpControlTransport preserves WS backoff on open+close without valid message and passes AbortSignal timeout in requestJson", async () => {
    vi.useFakeTimers();
    try {
      interface MockSocket {
        onopen: (() => void) | null;
        onmessage: ((ev: MessageEvent) => void) | null;
        onerror: (() => void) | null;
        onclose: (() => void) | null;
        close: () => void;
      }
      const sockets: MockSocket[] = [];
      let capturedSignal: AbortSignal | undefined;

      const fetchMock = vi.fn(async (_input: RequestInfo | URL, init?: RequestInit) => {
        capturedSignal = init?.signal ?? undefined;
        return {
          ok: true,
          status: 200,
          text: async () => JSON.stringify({ status: "ok", rid: 1 }),
        };
      });

      const transport = new HttpControlTransport({
        baseUrl: "https://daemon.example.test",
        fetchFn: fetchMock as unknown as typeof fetch,
        webSocketFactory: () => {
          const sock: MockSocket = {
            onopen: null,
            onmessage: null,
            onerror: null,
            onclose: null,
            close: () => {},
          };
          sockets.push(sock);
          return sock as unknown as WebSocket;
        },
      });

      await transport.health();
      expect(capturedSignal).toBeDefined();

      const unsub = transport.subscribeDeltaSync(0, vi.fn());
      expect(sockets).toHaveLength(1);

      // Open followed by immediate close WITHOUT valid message -> attempt=1 => 800ms delay.
      sockets[0]?.onopen?.();
      sockets[0]?.onclose?.();
      vi.advanceTimersByTime(799);
      expect(sockets).toHaveLength(1);
      vi.advanceTimersByTime(1);
      expect(sockets).toHaveLength(2);

      // Second open+close without message -> attempt=2 => 1600ms delay (no 800ms storm).
      sockets[1]?.onopen?.();
      sockets[1]?.onclose?.();
      vi.advanceTimersByTime(800);
      expect(sockets).toHaveLength(2);
      vi.advanceTimersByTime(800);
      expect(sockets).toHaveLength(3);

      // Third socket receives valid packet -> resets attempt to 0 => next close uses 800ms.
      sockets[2]?.onopen?.();
      const pkt: DeltaSyncPacket = {
        rid: 7,
        full_update: true,
        removed: [],
        torrents: [],
        server_stats: { ...EMPTY_SERVER_STATS, rid: 7 },
      };
      sockets[2]?.onmessage?.({ data: JSON.stringify(pkt) } as MessageEvent);
      sockets[2]?.onclose?.();
      vi.advanceTimersByTime(800);
      expect(sockets).toHaveLength(4);

      unsub();
    } finally {
      vi.useRealTimers();
    }
  });

  it("HttpControlTransport skips 30s timeout for long-running calls, uses 5m timeout for scan/orphan calls, and maps TimeoutError", async () => {
    const timeoutSpy = vi.spyOn(AbortSignal, "timeout");
    try {
      const seenSignals: Array<AbortSignal | undefined> = [];
      let rejectWithTimeout = false;

      const fetchMock = vi.fn(async (_input: RequestInfo | URL, init?: RequestInit) => {
        seenSignals.push(init?.signal ?? undefined);
        if (rejectWithTimeout) {
          const err = new Error("The operation timed out");
          err.name = "TimeoutError";
          throw err;
        }
        return {
          ok: true,
          status: 200,
          text: async () => JSON.stringify({ ok: true }),
        };
      });

      const transport = new HttpControlTransport({
        baseUrl: "https://daemon.example.test",
        fetchFn: fetchMock as unknown as typeof fetch,
      });

      await transport.createTorrent({ source_path: "/downloads/large.iso" });
      await transport.downloadUpdate({});
      await transport.relocateTorrentCluster(1, { dest: "/mnt/nas/downloads" });
      expect(seenSignals.slice(0, 3)).toEqual([undefined, undefined, undefined]);
      expect(timeoutSpy).not.toHaveBeenCalled();

      await transport.inspectTorrentFile(1, 0);
      await transport.scanTorrentFile(1, 0);
      await transport.scanOrphans({});
      await transport.sweepOrphans({ mode: "move_to_quarantine", confirmation_token: "tok" });
      expect(timeoutSpy).toHaveBeenCalledTimes(4);
      expect(timeoutSpy.mock.calls.every((args) => args[0] === 300_000)).toBe(true);

      rejectWithTimeout = true;
      await expect(transport.getStatus()).rejects.toMatchObject({
        status: 408,
        code: "request_timeout",
        message: expect.stringContaining("may still be running on the daemon"),
      });
    } finally {
      timeoutSpy.mockRestore();
    }
  });

  it("App guards overlapping watchdog getStatus polls and does not re-fetch update status on wsState changes", async () => {
    vi.useFakeTimers();
    try {
      let stateCb: ((s: WsConnectionState) => void) | undefined;
      let statusCalls = 0;
      let pendingStatusResolve: ((v: StatusResponse) => void) | null = null;
      let initialResolved = false;

      const transport = new MockControlTransport({ scope: "Admin", authenticated: true });
      const baseGetStatus = transport.getStatus.bind(transport);
      transport.getStatus = vi.fn(() => {
        statusCalls += 1;
        if (!initialResolved) {
          initialResolved = true;
          return baseGetStatus();
        }
        return new Promise<StatusResponse>((res) => {
          pendingStatusResolve = res;
        });
      });

      const origSub = transport.subscribeDeltaSync.bind(transport);
      transport.subscribeDeltaSync = (sinceRid, onPacket, onStateChange) => {
        stateCb = onStateChange;
        return origSub(sinceRid, onPacket, onStateChange);
      };

      render(<App transport={transport} initialWizardOpen={false} privacyHealthPollMs={50} />);

      await act(async () => {
        await Promise.resolve();
      });
      expect(transport.getUpdateStatusSpy).toHaveBeenCalledTimes(1);

      // Emit multiple wsState transitions; getUpdateStatus must NOT re-run.
      act(() => {
        stateCb?.("reconnecting");
        stateCb?.("connected");
        stateCb?.("error");
        stateCb?.("connected");
      });
      await act(async () => {
        await Promise.resolve();
      });
      expect(transport.getUpdateStatusSpy).toHaveBeenCalledTimes(1);

      // Trigger multiple watchdog intervals while the second getStatus call is stuck in-flight.
      const callsBeforeInterval = statusCalls;
      act(() => {
        vi.advanceTimersByTime(250);
      });
      expect(statusCalls).toBe(callsBeforeInterval + 1);

      // Resolve in-flight poll and advance another interval -> next poll may proceed.
      await act(async () => {
        const base = await baseGetStatus();
        pendingStatusResolve?.(base);
        await Promise.resolve();
      });
      const callsAfterResolve = statusCalls;
      act(() => {
        vi.advanceTimersByTime(50);
      });
      expect(statusCalls).toBe(callsAfterResolve + 1);
    } finally {
      vi.useRealTimers();
    }
  });
});

describe("M29 regressions: UI security, validation, visual truth", () => {
  it("urlSafety rejects backslash protocol-relative redirects (/\\, \\\\, \\/)", () => {
    expect(isSafeHttpOrRelativeUrl("/\\evil.example")).toBe(false);
    expect(isSafeHttpOrRelativeUrl("\\\\evil.example")).toBe(false);
    expect(isSafeHttpOrRelativeUrl("\\/evil.example")).toBe(false);
    expect(isSafeHttpOrRelativeUrl("\\evil.example")).toBe(false);
    expect(isSafeHttpOrRelativeUrl(" \n/\\evil.example")).toBe(false);
    expect(isSafeHttpOrRelativeUrl("//evil.example")).toBe(false);

    expect(isSafeHttpOrRelativeUrl("/downloads")).toBe(true);
    expect(isSafeHttpOrRelativeUrl("https://example.com/path")).toBe(true);

    expect(sanitizeStreamUrl("/\\evil.example/api/v1/torrents/1/stream/0")).toBeNull();
    expect(sanitizeStreamUrl("\\\\evil.example\\share")).toBeNull();
  });

  it("settingsStore rejects NaN/Infinity, does not mark skipped approvedSaveRoots committed, and handles partial failure", async () => {
    const invalidNan = {
      ...DEFAULT_APP_SETTINGS,
      minFreeSpaceReserveMiB: Number.NaN,
      maxDownloadKiBps: Number.POSITIVE_INFINITY,
      maxShareRatio: Number.NaN,
    };
    const errors = validateSettingsDraft(invalidNan);
    expect(errors.length).toBeGreaterThanOrEqual(2);

    // Skipped approvedSaveRoots (canUseCustomSavePath = false) must NOT be marked committed.
    const transport = new MockControlTransport({ scope: "DesktopUi", authenticated: true });
    let store = createSettingsStoreState(DEFAULT_APP_SETTINGS);
    store = updateSettingsDraft(store, "vpnInterfaceName", "wg1");
    store = updateSettingsDraft(store, "approvedSaveRoots", ["/downloads", "/untrusted"]);

    const skipRes = await commitSettingsDraft(store, transport, true, false);
    expect(skipRes.ok).toBe(true);
    if (skipRes.ok) {
      expect(transport.updateAdminNetworkSpy).toHaveBeenCalledWith({ vpnInterfaceName: "wg1" });
      expect(skipRes.nextState.committed.vpnInterfaceName).toBe("wg1");
      expect(skipRes.nextState.committed.approvedSaveRoots).toEqual(DEFAULT_APP_SETTINGS.approvedSaveRoots);
      expect(skipRes.nextState.dirtyKeys).toContain("approvedSaveRoots");
    }

    // Partial failure: network succeeds, hooks rejects -> only network is committed.
    const partialTransport = new MockControlTransport({ scope: "Admin", authenticated: true });
    partialTransport.updateAdminHooks = vi.fn().mockRejectedValue(new Error("hooks save failed"));
    let partialStore = createSettingsStoreState(DEFAULT_APP_SETTINGS);
    partialStore = updateSettingsDraft(partialStore, "vpnInterfaceName", "tun9");
    partialStore = updateSettingsDraft(partialStore, "externalHookProgram", "/usr/bin/bad");

    const partialRes = await commitSettingsDraft(partialStore, partialTransport, true, true);
    expect(partialRes.ok).toBe(false);
    if (!partialRes.ok) {
      expect(partialRes.errors).toEqual(["hooks save failed"]);
      expect(partialRes.nextState?.committed.vpnInterfaceName).toBe("tun9");
      expect(partialRes.nextState?.committed.externalHookProgram).toBe("");
      expect(partialRes.nextState?.dirtyKeys).toEqual(["externalHookProgram"]);
    }
  });

  it("PrivacyStatusPill renders advisory warning state and warning icon on external_ip_warning", async () => {
    const user = userEvent.setup();
    render(
      <PrivacyStatusPill
        settings={{
          ...DEFAULT_APP_SETTINGS,
          compartmentMode: "vpn_interface",
          vpnInterfaceName: "wg0",
          strictKillSwitch: true,
        }}
        wsState="connected"
        transportMode="ipc"
        scope="Admin"
        layout="sidebar"
        privacyHealth={{
          compartment_mode: "vpn_interface",
          compartment_ready: true,
          bound_interface: "wg0",
          dns_policy: "interface_dns_only",
          ipv6_leak_risk: false,
          encrypted_peers: 0,
          total_peers: 0,
          mse_fallback_peers: 0,
          blocked_internal_peers: 0,
          vpn_nat_pmp_enabled: false,
          external_ip_warning: "Observed non-tunnel address 203.0.113.5",
        }}
        onOpenWizard={vi.fn()}
      />,
    );

    const pillBtn = screen.getByTestId("privacy-pill-btn");
    expect(pillBtn).toHaveClass("is-exposed", "is-advisory");
    expect(pillBtn).not.toHaveClass("is-protected");
    // Warning exclamation path is rendered instead of checkmark path.
    expect(pillBtn.querySelector('path[d="M12 8.8v3.6m0 2.6h.01"]')).not.toBeNull();
    expect(pillBtn.querySelector('path[d="M9.4 12.1l1.8 1.8 3.5-3.7"]')).toBeNull();

    // Hovering SidebarKvHintRow opens tooltip cleanly without pos-effect infinite loop.
    await user.hover(screen.getByTestId("watchdog-row-session"));
    expect(await screen.findByRole("tooltip")).toHaveTextContent(/Session & Connection/i);
  });

  it("FirstRunWizard renders dohOrDotEndpoints input for bound_doh/bound_dot and runs validateSettingsDraft before updateAdminNetwork", async () => {
    const user = userEvent.setup();
    const transport = new MockControlTransport({ scope: "Admin", authenticated: true });
    const onComplete = vi.fn();

    render(
      <FirstRunWizard
        open={true}
        initialSettings={DEFAULT_APP_SETTINGS}
        transport={transport}
        capabilities={getRbacCapabilities("Admin")}
        onComplete={onComplete}
        onRunLeakTest={vi.fn()}
        onDismiss={vi.fn()}
      />,
    );

    expect(screen.queryByTestId("wizard-doh-dot-endpoints")).not.toBeInTheDocument();

    const dnsSelect = screen.getByLabelText("Wizard DNS Policy");
    await user.selectOptions(dnsSelect, "bound_doh");
    expect(screen.getByTestId("wizard-doh-dot-endpoints")).toBeInTheDocument();

    await user.selectOptions(dnsSelect, "bound_dot");
    expect(screen.getByTestId("wizard-doh-dot-endpoints")).toBeInTheDocument();

    // Advance to Step 3 with empty dohOrDotEndpoints -> validation must block updateAdminNetwork.
    await user.click(screen.getByRole("button", { name: "Next" }));
    await user.click(screen.getByRole("button", { name: "Next" }));
    await user.click(screen.getByRole("button", { name: /Finish & Apply Setup/i }));

    expect(screen.getByRole("alert")).toHaveTextContent(/encrypted DNS server/i);
    expect(transport.updateAdminNetworkSpy).not.toHaveBeenCalled();
    expect(onComplete).not.toHaveBeenCalled();

    // Go back to Step 1, enter endpoint, and submit successfully.
    await user.click(screen.getByRole("button", { name: "Back" }));
    await user.click(screen.getByRole("button", { name: "Back" }));
    await user.type(screen.getByTestId("wizard-doh-dot-endpoints"), "dns.quad9.net:853");

    await user.click(screen.getByRole("button", { name: "Next" }));
    await user.click(screen.getByRole("button", { name: "Next" }));
    await user.click(screen.getByRole("button", { name: /Finish & Apply Setup/i }));

    await waitFor(() => {
      expect(transport.updateAdminNetworkSpy).toHaveBeenCalledWith(
        expect.objectContaining({
          dnsPolicy: "bound_dot",
          dohOrDotEndpoints: "dns.quad9.net:853",
        }),
      );
      expect(onComplete).toHaveBeenCalledTimes(1);
    });
  });
});
