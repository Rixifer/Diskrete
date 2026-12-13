import { fireEvent, render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it } from "vitest";
import App from "../App";
import { loadUiPreferences } from "../state/uiPreferences";
import { makeSyntheticTorrent, MockControlTransport } from "./mockTransport";

describe("Bottom Telemetry Console", () => {
  beforeEach(() => {
    try {
      window.localStorage?.clear();
    } catch {
      // Ignore in Node environments without localStorage backing
    }
  });

  it("renders mini progress ring, resize handle, persistent actions across all 5 tabs, and supports ↑/↓/Esc", async () => {
    const user = userEvent.setup();
    const t1 = makeSyntheticTorrent(1, {
      name: "Nature.Documentary.2026.2160p.WEB-DL.Long.Release.Name",
      ui_state: "downloading",
      progress_ppm: 642_000,
      download_rate_bps: 4_200_000,
      upload_rate_bps: 635_000,
    });
    const t2 = makeSyntheticTorrent(4, {
      name: "Ubuntu-26.04-Desktop-amd64.iso",
      ui_state: "seeding",
      is_finished: true,
      is_seeding: true,
      progress_ppm: 1_000_000,
      upload_rate_bps: 1_850_000,
    });

    const transport = new MockControlTransport({
      authenticated: true,
      scope: "Admin",
      torrents: [t1, t2],
    });

    render(<App transport={transport} initialWizardOpen={false} />);

    // Open inspector on row 1
    await user.click(screen.getByTestId("torrent-row-1"));
    const panel = screen.getByTestId("inspector-panel");
    expect(panel).toBeInTheDocument();
    expect(panel).toHaveTextContent("64%");
    expect(screen.getByTitle(t1.name)).toBeInTheDocument();

    // True-bottom global status strip stays rendered
    expect(screen.getByTestId("workspace-status-strip")).toHaveTextContent(
      /Switch torrent · Esc Close inspector/,
    );

    // Drag-resize handle keyboard adjustment updates aria-valuenow (and persists when localStorage exists)
    const resizeHandle = screen.getByTestId("inspector-resize-handle");
    resizeHandle.focus();
    fireEvent.keyDown(resizeHandle, { key: "ArrowUp" });
    expect(resizeHandle).toHaveAttribute("aria-valuenow", "360");
    if (window.localStorage) {
      expect(loadUiPreferences().inspectorHeightPx).toBe(360);
    }

    // Actions stay accessible across all 5 tabs
    for (const tabId of ["overview", "files", "peers", "trackers", "pieces"] as const) {
      await user.click(screen.getByTestId(`inspector-tab-${tabId}`));
      expect(panel.querySelector(".inspector-actions")).toHaveTextContent(/Pause|Resume/);
      expect(panel.querySelector(".inspector-actions")).toHaveTextContent("Recheck");
      expect(panel.querySelector(".inspector-actions")).toHaveTextContent("Remove");
      expect(panel.querySelector(".inspector-actions")).toHaveTextContent("Delete Files");
    }

    // ArrowDown switches live to torrent #4 without closing
    document.body.focus();
    fireEvent.keyDown(window, { key: "ArrowDown" });
    expect(screen.getByTestId("inspector-panel")).toHaveTextContent("Ubuntu-26.04-Desktop-amd64.iso");

    // ArrowUp switches back to torrent #1
    fireEvent.keyDown(window, { key: "ArrowUp" });
    expect(screen.getByTestId("inspector-panel")).toHaveTextContent(t1.name);

    // Escape closes inspector
    fireEvent.keyDown(window, { key: "Escape" });
    expect(screen.queryByTestId("inspector-panel")).toBeNull();
  });
});
