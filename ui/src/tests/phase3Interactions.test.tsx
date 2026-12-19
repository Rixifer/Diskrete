import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";
import App from "../App";
import { TorrentRow } from "../components/TorrentRow";
import { orderTorrentsForDisplay } from "../components/TorrentTable";
import { TrackerManagerModal } from "../components/TrackerManagerModal";
import { getRbacCapabilities } from "../security/rbac";
import { makeSyntheticTorrent, MockControlTransport } from "./mockTransport";

describe("Phase 3 interaction and regression fixes", () => {
  it("portals the row overflow menu and keeps Inspector open on single Escape (D1, D3)", async () => {
    const user = userEvent.setup();
    const transport = new MockControlTransport({
      scope: "Admin",
      authenticated: true,
      torrents: [
        makeSyntheticTorrent(4, {
          name: "Ubuntu-26.04-Desktop-amd64.iso",
          is_finished: true,
          is_seeding: true,
          progress_ppm: 1_000_000,
        }),
      ],
    });

    render(<App transport={transport} initialWizardOpen={false} />);
    const row = await screen.findByTestId("torrent-row-4");
    await user.click(row);
    expect(await screen.findByTestId("inspector-panel")).toBeInTheDocument();

    const moreBtn = screen.getByTestId("row-actions-menu-btn-4");
    await user.click(moreBtn);
    const menu = await screen.findByTestId("row-actions-menu-4");
    expect(menu.getAttribute("data-floating-popover-open")).toBe("true");
    expect(menu.parentElement).toBe(document.body);

    fireEvent.keyDown(window, { key: "Escape" });
    await waitFor(() => {
      expect(screen.queryByTestId("row-actions-menu-4")).toBeNull();
    });
    expect(screen.getByTestId("inspector-panel")).toBeInTheDocument();
  });

  it("renders row overflow menu in Comfortable and Mobile layouts and hides it for ReadOnly (D4, D5)", () => {
    const sample = makeSyntheticTorrent(10, { name: "Archive.tar.zst" });
    const adminCaps = getRbacCapabilities("Admin");
    const readOnlyCaps = getRbacCapabilities("ReadOnly");

    const { rerender } = render(
      <TorrentRow
        torrent={sample}
        topOffset={0}
        rowHeight={86}
        isSelected={false}
        isMobileLayout={false}
        density="comfortable"
        capabilities={adminCaps}
        onSelect={vi.fn()}
        onPause={vi.fn()}
        onResume={vi.fn()}
        onRecheck={vi.fn()}
        onRemove={vi.fn()}
      />,
    );
    expect(screen.getByTestId("row-actions-menu-btn-10")).toBeInTheDocument();

    rerender(
      <TorrentRow
        torrent={sample}
        topOffset={0}
        rowHeight={142}
        isSelected={false}
        isMobileLayout={true}
        density="compact"
        capabilities={adminCaps}
        onSelect={vi.fn()}
        onPause={vi.fn()}
        onResume={vi.fn()}
        onRecheck={vi.fn()}
        onRemove={vi.fn()}
      />,
    );
    expect(screen.getByTestId("row-actions-menu-btn-10")).toBeInTheDocument();

    rerender(
      <TorrentRow
        torrent={sample}
        topOffset={0}
        rowHeight={142}
        isSelected={false}
        isMobileLayout={true}
        density="compact"
        capabilities={readOnlyCaps}
        onSelect={vi.fn()}
        onPause={vi.fn()}
        onResume={vi.fn()}
        onRecheck={vi.fn()}
        onRemove={vi.fn()}
      />,
    );
    expect(screen.queryByTestId("row-actions-menu-btn-10")).toBeNull();
  });

  it("excludes collapsed groups from keyboard ordering (D6)", () => {
    const active = makeSyntheticTorrent(1, { name: "Active.mkv", is_finished: false, is_seeding: false });
    const completed = makeSyntheticTorrent(2, {
      name: "Done.iso",
      is_finished: true,
      is_seeding: false,
      paused: true,
      progress_ppm: 1_000_000,
    });
    const orderedAll = orderTorrentsForDisplay([active, completed], true, new Set());
    expect(orderedAll.map((t) => t.id)).toEqual([1, 2]);

    const orderedCollapsed = orderTorrentsForDisplay([active, completed], true, new Set(["active"]));
    expect(orderedCollapsed.map((t) => t.id)).toEqual([2]);
  });

  it("resets TrackerManagerModal to Domains tab and clears passkey on close/reopen (D7)", async () => {
    const user = userEvent.setup();
    const transport = new MockControlTransport({ scope: "Admin", authenticated: true });
    const onClose = vi.fn();

    const { rerender } = render(
      <TrackerManagerModal
        open={true}
        transport={transport}
        capabilities={getRbacCapabilities("Admin")}
        onClose={onClose}
      />,
    );
    await screen.findByTestId("tracker-summary-pane");
    await user.click(screen.getByTestId("tracker-tab-batch"));
    await user.click(screen.getByTestId("batch-op-rotate_passkey"));
    const pkInput = await screen.findByTestId("batch-new-passkey-input");
    await user.type(pkInput, "secret-token-value");

    rerender(
      <TrackerManagerModal
        open={false}
        transport={transport}
        capabilities={getRbacCapabilities("Admin")}
        onClose={onClose}
      />,
    );
    rerender(
      <TrackerManagerModal
        open={true}
        transport={transport}
        capabilities={getRbacCapabilities("Admin")}
        onClose={onClose}
      />,
    );

    expect(await screen.findByTestId("tracker-summary-pane")).toBeInTheDocument();
    await user.click(screen.getByTestId("tracker-tab-batch"));
    expect(screen.getByTestId("batch-op-swap_domain")).toHaveAttribute("aria-pressed", "true");
    await user.click(screen.getByTestId("batch-op-rotate_passkey"));
    expect(screen.getByTestId("batch-new-passkey-input")).toHaveValue("");
  });
});
