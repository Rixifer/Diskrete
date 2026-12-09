import { useState } from "react";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";
import App from "../App";
import { ModalDialog } from "../components/ModalDialog";
import {
  applyDeltaPacket,
  createEmptyDeltaState,
  EMPTY_SERVER_STATS,
} from "../state/deltaStore";
import { makeSyntheticTorrent, MockControlTransport } from "./mockTransport";

function ModalHarness({ closeOnBackdropClick = true }: { closeOnBackdropClick?: boolean }) {
  const [open, setOpen] = useState(false);
  return (
    <div>
      <button type="button" data-testid="modal-invoker" onClick={() => setOpen(true)}>
        Open Dialog
      </button>
      <ModalDialog
        open={open}
        labelledBy="harness-dialog-title"
        onClose={() => setOpen(false)}
        closeOnBackdropClick={closeOnBackdropClick}
        cardTestId="harness-dialog"
      >
        <h2 id="harness-dialog-title">Harness Dialog</h2>
        <button type="button" data-testid="modal-inside-btn" onClick={() => setOpen(false)}>
          Done
        </button>
      </ModalDialog>
    </div>
  );
}

describe("PR-2.16: Modern Web Platform Polish", () => {
  it("ModalDialog opens with showModal(), wires aria-labelledby, handles Esc & outside pointer dismiss, and restores focus", async () => {
    const showModalSpy = vi.spyOn(HTMLDialogElement.prototype, "showModal");
    render(<ModalHarness />);

    const invoker = screen.getByTestId("modal-invoker");
    invoker.focus();
    expect(document.activeElement).toBe(invoker);

    fireEvent.click(invoker);
    const dialog = screen.getByTestId("harness-dialog") as HTMLDialogElement;
    expect(showModalSpy).toHaveBeenCalled();
    expect(dialog).toHaveAttribute("aria-labelledby", "harness-dialog-title");
    expect(dialog.open).toBe(true);

    // Cancel (Esc) closes and restores focus to invoker.
    fireEvent(dialog, new Event("cancel", { bubbles: false, cancelable: true }));
    await waitFor(() => {
      expect(screen.queryByTestId("harness-dialog")).toBeNull();
    });
    expect(document.activeElement).toBe(invoker);

    // Re-open and test WebKitGTK/Safari coordinate pointer-outside backdrop dismiss fallback.
    fireEvent.click(invoker);
    const reopened = screen.getByTestId("harness-dialog") as HTMLDialogElement;
    reopened.getBoundingClientRect = () =>
      ({
        left: 100,
        right: 400,
        top: 100,
        bottom: 300,
        width: 300,
        height: 200,
        x: 100,
        y: 100,
        toJSON: () => ({}),
      }) as DOMRect;

    fireEvent(
      reopened,
      new MouseEvent("pointerdown", { bubbles: true, clientX: 20, clientY: 20 }),
    );
    fireEvent(
      reopened,
      new MouseEvent("pointerup", { bubbles: true, clientX: 20, clientY: 20 }),
    );
    await waitFor(() => {
      expect(screen.queryByTestId("harness-dialog")).toBeNull();
    });
    expect(document.activeElement).toBe(invoker);

    showModalSpy.mockRestore();
  });

  it("mounts aria-live=polite toast region permanently, uses view-only document.title, skip link, <search>, and ARIA controls", async () => {
    const user = userEvent.setup();
    const secretTitle = "Private.ISO.2026-CONFIDENTIAL";
    const transport = new MockControlTransport({
      torrents: [makeSyntheticTorrent(1, { name: secretTitle })],
    });

    const { unmount } = render(
      <App transport={transport} initialView="torrents" isMobileLayoutOverride={false} />,
    );

    // Permanent live region exists even with no active toast.
    const toastRegion = screen.getByTestId("floating-toast-region");
    expect(toastRegion).toHaveAttribute("aria-live", "polite");

    // View-only document.title never leaks torrent names.
    expect(document.title).toBe("Downloads | Diskrete");
    expect(document.title).not.toContain(secretTitle);

    // Skip link points to #main-content landmark.
    const skipLink = screen.getByText("Skip to main content");
    expect(skipLink).toHaveAttribute("href", "#main-content");
    expect(document.getElementById("main-content")).not.toBeNull();

    // Search landmark and pressed filter pills.
    expect(document.querySelector('search[aria-label="Filter and search downloads"]')).not.toBeNull();
    const allFilterBtn = screen.getByRole("button", { name: /^All\b/i });
    expect(allFilterBtn).toHaveAttribute("aria-pressed", "true");

    // Sort menu ARIA + keyboard navigation (ArrowDown, End, Escape) + focus restoration.
    const sortBtn = screen.getByTestId("sort-picker-btn");
    await user.click(sortBtn);
    const sortMenu = screen.getByTestId("sort-menu-popover");
    expect(sortMenu).toHaveAttribute("role", "menu");
    const items = screen.getAllByRole("menuitemradio");
    expect(items.length).toBeGreaterThan(1);
    expect(items[0]).toHaveAttribute("aria-checked", "true");

    items[0]?.focus();
    fireEvent.keyDown(sortMenu, { key: "ArrowDown" });
    expect(document.activeElement).toBe(items[1]);
    fireEvent.keyDown(sortMenu, { key: "End" });
    expect(document.activeElement).toBe(items[items.length - 1]);
    fireEvent.keyDown(document, { key: "Escape" });
    await waitFor(() => {
      expect(screen.queryByTestId("sort-menu-popover")).toBeNull();
    });
    expect(document.activeElement).toBe(sortBtn);

    // Navigate to Settings -> view-only Settings title.
    await user.click(screen.getByRole("button", { name: "Settings" }));
    expect(document.title).toBe("Settings | Diskrete");
    unmount();

    // Unauthenticated pairing screen -> Sign In title.
    const unauth = new MockControlTransport({ authenticated: false, torrents: [] });
    render(<App transport={unauth} />);
    expect(document.title).toBe("Sign In | Diskrete");
  });

  it("deltaStore merges multi-chunk full_update packets sharing the same rid", () => {
    let state = createEmptyDeltaState();
    const t1 = makeSyntheticTorrent(1, { name: "chunk-one.bin" });
    const t2 = makeSyntheticTorrent(2, { name: "chunk-two.bin" });

    state = applyDeltaPacket(state, {
      rid: 7,
      full_update: true,
      chunk_index: 0,
      chunk_total: 2,
      torrents: [t1],
      patches: [],
      removed: [],
      server_stats: { ...EMPTY_SERVER_STATS, rid: 7, total_torrents: 2 },
    });
    expect(state.rid).toBe(7);
    expect(state.orderedIds).toEqual([1]);

    state = applyDeltaPacket(state, {
      rid: 7,
      full_update: false,
      chunk_index: 1,
      chunk_total: 2,
      torrents: [t2],
      patches: [],
      removed: [],
      server_stats: { ...EMPTY_SERVER_STATS, rid: 7, total_torrents: 2 },
    });
    expect(state.rid).toBe(7);
    expect(state.orderedIds).toEqual([1, 2]);
    expect(state.byId.get(1)?.name).toBe("chunk-one.bin");
    expect(state.byId.get(2)?.name).toBe("chunk-two.bin");
  });
});
