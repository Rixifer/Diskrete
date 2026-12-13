import { act, fireEvent, render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { BrandLogo, useBrandAnimationLatch } from "../components/BrandLogo";
import App from "../App";
import { COMPACT_ROW_HEIGHT, MAX_RENDERED_ROWS } from "../components/TorrentTable";
import { applyDeltaPacket, createEmptyDeltaState } from "../state/deltaStore";
import type { DeltaSyncPacket, TorrentUiState } from "../types/api";
import { DEFAULT_APP_SETTINGS } from "../types/settings";
import { formatBytes, formatSpeed, formatTorrentEta, formatTorrentSize, formatUiStateLabel } from "../utils/format";
import { makeSyntheticTorrent, MockControlTransport } from "./mockTransport";

describe("Group 1: 10,000-Torrent Virtualized Scroll & rid Delta-Patch DOM Stability", () => {
  it("renders bounded DOM rows for 10,000 torrents, scrolls smoothly, and preserves DOM node identity on patch", () => {
    vi.useFakeTimers();
    vi.setSystemTime(new Date("2026-01-01T00:00:00Z"));
    try {
      const torrents = Array.from({ length: 10_000 }, (_, i) => makeSyntheticTorrent(i + 1));
      const transport = new MockControlTransport({
        scope: "Admin",
        authenticated: true,
        torrents,
      });

      render(<App transport={transport} initialWizardOpen={false} />);

      // Verify total count is 10,000 while DOM rows are tightly bounded (<= 40).
      expect(screen.getByTestId("sidebar-filter-all")).toHaveTextContent(/All\s*10000/);
      expect(screen.getByRole("grid")).toHaveAttribute("aria-rowcount", "10000");
      const initialRows = screen.getAllByTestId(/^torrent-row-/);
      expect(initialRows.length).toBeGreaterThan(5);
      expect(initialRows.length).toBeLessThanOrEqual(MAX_RENDERED_ROWS);

      // Opt in to the optional Peers column via Tools menu so we verify both progress and peer delta patching.
      fireEvent.click(screen.getByTestId("columns-picker-btn"));
      fireEvent.click(screen.getByLabelText("Peers"));
      fireEvent.click(screen.getByTestId("columns-picker-btn"));

      // Capture exact DOM references for sibling rows 1, 2, 4 and patched row 3.
      const row1Before = screen.getByTestId("torrent-row-1");
      const row2Before = screen.getByTestId("torrent-row-2");
      const row3Before = screen.getByTestId("torrent-row-3");
      const row4Before = screen.getByTestId("torrent-row-4");

      // Push incremental rid=2 patch updating ONLY torrent #3.
      const patchPacket: DeltaSyncPacket = {
        rid: 2,
        full_update: false,
        removed: [],
        patches: [
          {
            id: 3,
            progress_ppm: 985_000,
            num_have: 985,
            connected_peers: 42,
          },
        ],
        server_stats: {
          rid: 2,
          total_torrents: 10_000,
          active_torrents: 10_000,
          paused_torrents: 0,
          seeding_torrents: 2000,
          connected_peers: 500,
          total_uploaded: 99_999,
          total_downloaded: 888_888,
        },
      };

      act(() => {
        transport.emitDeltaPacket(patchPacket);
        vi.advanceTimersByTime(1_000);
      });

      // Patched row reflects updated progress & peers.
      const row3After = screen.getByTestId("torrent-row-3");
      expect(row3After).toHaveTextContent("98.5%");
      expect(row3After).toHaveTextContent("42/40");

      // Untouched sibling rows retain exact DOM node references (zero unmount/remount thrash).
      expect(screen.getByTestId("torrent-row-1")).toBe(row1Before);
      expect(screen.getByTestId("torrent-row-2")).toBe(row2Before);
      expect(screen.getByTestId("torrent-row-4")).toBe(row4Before);
      expect(row3After).toBe(row3Before);

      // Virtual scroll down to row ~5000 out of 10,000.
      const viewport = screen.getByTestId("torrent-virtual-viewport");
      fireEvent.scroll(viewport, { target: { scrollTop: 5000 * COMPACT_ROW_HEIGHT } });

      const scrolledRows = screen.getAllByTestId(/^torrent-row-/);
      expect(scrolledRows.length).toBeLessThanOrEqual(MAX_RENDERED_ROWS);
      expect(screen.getByTestId("torrent-row-5001")).toHaveTextContent("Linux-Distro-5001.iso");
      expect(screen.queryByTestId("torrent-row-1")).not.toBeInTheDocument();
    } finally {
      vi.useRealTimers();
    }
  });

  it("ignores stale out-of-order rid packets and handles removals cleanly", () => {
    const t1 = makeSyntheticTorrent(1);
    const t2 = makeSyntheticTorrent(2);
    let state = createEmptyDeltaState();

    state = applyDeltaPacket(state, {
      rid: 5,
      full_update: true,
      removed: [],
      torrents: [t1, t2],
      server_stats: {
        rid: 5,
        total_torrents: 2,
        active_torrents: 2,
        paused_torrents: 0,
        seeding_torrents: 0,
        connected_peers: 5,
        total_uploaded: 0,
        total_downloaded: 0,
      },
    });

    // Stale packet rid=4 must be ignored without changing object identity.
    const afterStale = applyDeltaPacket(state, {
      rid: 4,
      full_update: false,
      removed: [1],
      server_stats: state.stats,
    });
    expect(afterStale).toBe(state);
    expect(afterStale.byId.has(1)).toBe(true);

    // Newer packet rid=6 removes #1 while preserving #2 reference.
    const afterRemove = applyDeltaPacket(state, {
      rid: 6,
      full_update: false,
      removed: [1],
      server_stats: { ...state.stats, rid: 6, total_torrents: 1 },
    });
    expect(afterRemove.byId.has(1)).toBe(false);
    expect(afterRemove.byId.get(2)).toBe(t2);
  });

  it("supports responsive mobile virtualized card layout and server-side pagination queries", async () => {
    const torrents = Array.from({ length: 200 }, (_, i) => makeSyntheticTorrent(i + 1));
    const transport = new MockControlTransport({
      scope: "Admin",
      authenticated: true,
      torrents,
    });

    const { rerender } = render(
      <App transport={transport} initialWizardOpen={false} isMobileLayoutOverride={true} />,
    );

    const row1 = screen.getByTestId("torrent-row-1");
    expect(row1.className).toContain("is-mobile-card");
    expect(screen.getAllByTestId(/^torrent-row-/).length).toBeLessThanOrEqual(MAX_RENDERED_ROWS);

    rerender(
      <App transport={transport} initialWizardOpen={false} isMobileLayoutOverride={false} />,
    );
    fireEvent.click(screen.getByRole("button", { name: /^Settings/i }));
    fireEvent.click(screen.getByRole("tab", { name: "Appearance" }));
    fireEvent.click(screen.getByTestId("density-toggle-compact"));
    fireEvent.click(screen.getByRole("button", { name: "Downloads" }));
    const serverPagedCheckbox = screen.getByRole("checkbox", { name: /Server Paged/i });
    fireEvent.click(serverPagedCheckbox);
    await act(async () => {
      await Promise.resolve();
    });
    expect(transport.listTorrentsSpy).toHaveBeenCalledWith(
      expect.objectContaining({
        filter: "all",
        sort: "id",
        desc: false,
        offset: 0,
        limit: 100,
      }),
    );
  });

  it("formats checking/unknown state labels in title case and renders pending metadata without 0 B / Complete / ∞", () => {
    expect(formatUiStateLabel("checking")).toBe("Checking");
    expect(formatUiStateLabel("queued")).toBe("Queued");
    expect(formatUiStateLabel("verifying_data")).toBe("Verifying data");

    const metadataTorrent = makeSyntheticTorrent(8, {
      name: "Stalled.Metadata.Magnet.2026",
      ui_state: "fetching_metadata",
      metadata_known: false,
      is_finished: false,
      is_seeding: false,
      progress_ppm: 0,
      total_size: 0,
      left_bytes: 0,
      connected_peers: 0,
      known_peers: 0,
    });
    const checkingTorrent = makeSyntheticTorrent(7, {
      name: "Checking.Hash.Archive.2026",
      ui_state: "checking" as TorrentUiState,
      progress_ppm: 485_000,
      total_size: 4_000_000_000,
      left_bytes: 2_060_000_000,
    });

    expect(formatTorrentSize(metadataTorrent)).toEqual({ primary: "—", sub: "Pending" });
    expect(formatTorrentEta(metadataTorrent)).toBe("—");
    expect(formatTorrentEta(checkingTorrent)).toBe("—");

    const transport = new MockControlTransport({
      scope: "Admin",
      authenticated: true,
      torrents: [checkingTorrent, metadataTorrent],
    });

    render(<App transport={transport} initialWizardOpen={false} />);

    const checkingRow = screen.getByTestId("torrent-row-7");
    expect(checkingRow).toHaveTextContent("Checking");
    expect(checkingRow.querySelector(".state-pill")?.textContent).toBe("Checking");

    const metadataRow = screen.getByTestId("torrent-row-8");
    expect(metadataRow).toHaveTextContent("Metadata");
    expect(metadataRow).toHaveTextContent("Pending");
    expect(metadataRow).not.toHaveTextContent("0 B");
    expect(metadataRow).not.toHaveTextContent("Complete");
    expect(metadataRow).not.toHaveTextContent("∞");
  });

  it("displays clear Private and Public tracker indicators when the Tracker column is toggled on", () => {
    const publicTorrent = makeSyntheticTorrent(10, { name: "Public.Release", is_private: false });
    const privateTorrent = makeSyntheticTorrent(11, { name: "Private.Release", is_private: true });
    const transport = new MockControlTransport({
      scope: "Admin",
      authenticated: true,
      torrents: [publicTorrent, privateTorrent],
    });

    render(<App transport={transport} initialWizardOpen={false} />);

    fireEvent.click(screen.getByTestId("columns-picker-btn"));
    fireEvent.click(screen.getByTestId("column-toggle-tracker"));

    const publicRow = screen.getByTestId("torrent-row-10");
    expect(publicRow).toHaveTextContent("Public");
    expect(publicRow.querySelector('[aria-label="Public torrent"]')).toBeInTheDocument();

    const privateRow = screen.getByTestId("torrent-row-11");
    expect(privateRow).toHaveTextContent("Private");
    expect(privateRow.querySelector('[aria-label="Private tracker"]')).toBeInTheDocument();
  });

  it("latches brand animation for full duration on hover, ignoring exit and mid-flight re-hover", () => {
    const Harness = () => {
      const { isAnimating, triggerAnimation } = useBrandAnimationLatch(1580);
      return (
        <button type="button" data-testid="brand-latch-btn" onMouseEnter={triggerAnimation}>
          <BrandLogo size={24} animating={isAnimating} />
        </button>
      );
    };

    vi.useFakeTimers();
    try {
      render(<Harness />);
      const btn = screen.getByTestId("brand-latch-btn");
      const svg = btn.querySelector("svg.brand-mark");
      expect(svg).not.toBeNull();
      expect(svg).not.toHaveClass("is-animating");

      fireEvent.mouseEnter(btn);
      expect(svg).toHaveClass("is-animating");

      // Leaving hover early keeps the animation running.
      fireEvent.mouseLeave(btn);
      expect(svg).toHaveClass("is-animating");

      // Re-entering mid-flight does not extend or reset the 1580ms timer.
      act(() => {
        vi.advanceTimersByTime(500);
      });
      fireEvent.mouseEnter(btn);
      expect(svg).toHaveClass("is-animating");

      // Just before 1580ms total elapsed, still animating; at 1580ms it clears.
      act(() => {
        vi.advanceTimersByTime(1079);
      });
      expect(svg).toHaveClass("is-animating");

      act(() => {
        vi.advanceTimersByTime(1);
      });
      expect(svg).not.toHaveClass("is-animating");

      // Subsequent hover after completion starts a fresh cycle.
      fireEvent.mouseEnter(btn);
      expect(svg).toHaveClass("is-animating");
    } finally {
      vi.useRealTimers();
    }
  });

  it("renders B2 unified sidebar queue counts, switches view on filter click, and keeps long VPN names single-line with tooltip", () => {
    const downloading = makeSyntheticTorrent(1, { paused: false, is_finished: false, is_seeding: false });
    const seeding = makeSyntheticTorrent(2, { paused: false, is_finished: true, is_seeding: true });
    const paused = makeSyntheticTorrent(3, { paused: true, is_finished: false, is_seeding: false });
    const transport = new MockControlTransport({
      scope: "Admin",
      authenticated: true,
      torrents: [downloading, seeding, paused],
    });

    render(
      <App
        transport={transport}
        initialWizardOpen={false}
        isMobileLayoutOverride={false}
        initialSettings={{
          ...DEFAULT_APP_SETTINGS,
          compartmentMode: "vpn_interface",
          vpnInterfaceName: "wg-mullvad-ultra-long-adapter-name-us-east-04",
          strictKillSwitch: true,
        }}
      />,
    );

    expect(screen.getByTestId("sidebar-filter-all")).toHaveTextContent(/All\s*3/);
    expect(screen.getByTestId("sidebar-filter-active")).toHaveTextContent(/Active\s*2/);
    expect(screen.getByTestId("sidebar-filter-downloading")).toHaveTextContent(/Downloading\s*1/);
    expect(screen.getByTestId("sidebar-filter-seeding")).toHaveTextContent(/Seeding\s*1/);
    expect(screen.getByTestId("sidebar-filter-paused")).toHaveTextContent(/Paused\s*1/);
    expect(screen.getByTestId("sidebar-filter-completed")).toHaveTextContent(/Completed\s*1/);

    const adapterEl = document.querySelector(".sb-route-adapter");
    expect(adapterEl).toHaveTextContent("wg-mullvad-ultra-long-adapter-name-us-east-04");
    expect(adapterEl).toHaveAttribute("title", "wg-mullvad-ultra-long-adapter-name-us-east-04");

    fireEvent.click(screen.getByTestId("sidebar-filter-seeding"));
    expect(screen.queryByTestId("torrent-row-1")).not.toBeInTheDocument();
    expect(screen.getByTestId("torrent-row-2")).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: "Settings" }));
    expect(screen.getByTestId("settings-view")).toBeInTheDocument();
    expect(screen.queryByTestId("sidebar-filter-paused")).not.toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: "Downloads" }));
    expect(screen.queryByTestId("settings-view")).not.toBeInTheDocument();

    fireEvent.click(screen.getByTestId("sidebar-filter-paused"));
    expect(screen.getByTestId("torrent-row-3")).toBeInTheDocument();
  });

  it("formats sizes and speeds in GB/MB/KB, omits Complete/left subtext in Size, and supports Progress Display setting", () => {
    expect(formatBytes(2048)).toBe("2.00 KB");
    expect(formatBytes(4_831_838_208)).toBe("4.50 GB");
    expect(formatSpeed(4_204_789)).toBe("4.01 MB/s");

    const activeTorrent = makeSyntheticTorrent(1, {
      name: "Active.Iso",
      ui_state: "downloading",
      is_finished: false,
      progress_ppm: 642_000,
      total_size: 4_831_838_208,
      left_bytes: 1_728_722_042,
      download_rate_bps: 4_204_789,
    });
    const completedTorrent = makeSyntheticTorrent(2, {
      name: "Done.Iso",
      ui_state: "completed",
      is_finished: true,
      progress_ppm: 1_000_000,
      total_size: 2_147_483_648,
      left_bytes: 0,
    });

    const transport = new MockControlTransport({
      scope: "Admin",
      authenticated: true,
      torrents: [activeTorrent, completedTorrent],
    });

    render(<App transport={transport} initialWizardOpen={false} />);

    const row1 = screen.getByTestId("torrent-row-1");
    const row2 = screen.getByTestId("torrent-row-2");
    expect(row1.querySelector(".cell-size")).toHaveTextContent("4.50 GB");
    expect(row1.querySelector(".cell-size")).not.toHaveTextContent("left");
    expect(row2.querySelector(".cell-size")).toHaveTextContent("2.00 GB");
    expect(row2.querySelector(".cell-size")).not.toHaveTextContent("Complete");
    expect(row1.querySelector(".progress-track")).not.toBeNull();

    fireEvent.click(screen.getByRole("button", { name: "Settings" }));
    fireEvent.click(screen.getByRole("tab", { name: "Appearance" }));
    fireEvent.click(screen.getByTestId("progress-display-ratio"));
    fireEvent.click(screen.getByRole("button", { name: "Downloads" }));

    const row1Ratio = screen.getByTestId("torrent-row-1");
    expect(row1Ratio.querySelector(".progress-track")).toBeNull();
    expect(row1Ratio.querySelector('[data-testid="progress-ratio-text"]')).toHaveTextContent(/2\.9 GB \/ 4\.5 GB/);

    fireEvent.click(screen.getByRole("button", { name: "Settings" }));
    fireEvent.click(screen.getByRole("tab", { name: "Appearance" }));
    fireEvent.click(screen.getByTestId("progress-display-bar"));
    fireEvent.click(screen.getByRole("button", { name: "Downloads" }));

    expect(screen.getByTestId("torrent-row-1").querySelector(".progress-track")).not.toBeNull();
  });

  it("groups queue sections in compact All view, collapses groups, renders contextual actions, and docks Add Torrent CTA in sidebar", () => {
    const downloading = makeSyntheticTorrent(1, {
      name: "Active.Iso",
      ui_state: "downloading",
      is_finished: false,
      is_seeding: false,
    });
    const awaitingSelect = makeSyntheticTorrent(2, {
      name: "Select.Iso",
      ui_state: "paused",
      paused: true,
      awaiting_file_selection: true,
      is_finished: false,
      is_seeding: false,
    });
    const quarantined = makeSyntheticTorrent(3, {
      name: "Quarantined.Bundle",
      ui_state: "paused",
      paused: true,
      quarantine_reason: "Executable payload blocked",
      is_finished: true,
      is_seeding: false,
    });
    const completed = makeSyntheticTorrent(4, {
      name: "Completed.Iso",
      ui_state: "completed",
      paused: true,
      is_finished: true,
      is_seeding: false,
    });

    const transport = new MockControlTransport({
      scope: "Admin",
      authenticated: true,
      torrents: [downloading, awaitingSelect, quarantined, completed],
    });

    render(<App transport={transport} initialWizardOpen={false} />);

    // Desktop Add Torrent CTA lives inside the floating top capsule without duplicating in the sidebar.
    const addButtons = screen.getAllByTestId("open-add-torrent-btn");
    expect(addButtons).toHaveLength(1);
    const addBtn = addButtons[0]!;
    expect(addBtn.closest(".workspace-topbar")).not.toBeNull();
    expect(addBtn.closest(".workspace-sidebar")).toBeNull();

    // All three groups render cleanly.
    const activeGroup = screen.getByTestId("torrent-group-active");
    const attentionGroup = screen.getByTestId("torrent-group-attention");
    const completedGroup = screen.getByTestId("torrent-group-completed");
    expect(activeGroup).toHaveTextContent(/Active\s*1/);
    expect(attentionGroup).toHaveTextContent(/Needs attention\s*2/);
    expect(completedGroup).toHaveTextContent(/Completed\s*1/);

    // Contextual row action labels render for file selection and quarantine review.
    expect(screen.getByTestId("torrent-row-2").querySelector(".btn-action-primary")).toHaveTextContent(
      "Select files",
    );
    expect(screen.getByTestId("torrent-row-3").querySelector(".btn-action-primary")).toHaveTextContent(
      "Review",
    );

    // Collapsing Needs attention hides its rows while toggling aria-expanded.
    const attentionToggle = attentionGroup.querySelector(".torrent-group-header") as HTMLButtonElement;
    expect(attentionToggle).toHaveAttribute("aria-expanded", "true");
    fireEvent.click(attentionToggle);
    expect(attentionToggle).toHaveAttribute("aria-expanded", "false");
    expect(screen.queryByTestId("torrent-row-2")).not.toBeInTheDocument();
    expect(screen.queryByTestId("torrent-row-3")).not.toBeInTheDocument();
    expect(screen.getByTestId("torrent-row-1")).toBeInTheDocument();
    expect(screen.getByTestId("torrent-row-4")).toBeInTheDocument();

    fireEvent.click(attentionToggle);
    expect(attentionToggle).toHaveAttribute("aria-expanded", "true");
    expect(screen.getByTestId("torrent-row-2")).toBeInTheDocument();
    expect(screen.getByTestId("torrent-row-3")).toBeInTheDocument();
  });
});
