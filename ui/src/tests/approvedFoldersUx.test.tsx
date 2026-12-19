import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";
import App from "../App";
import { AddTorrentSheet } from "../components/AddTorrentSheet";
import { getRbacCapabilities } from "../security/rbac";
import { MockControlTransport } from "./mockTransport";

describe("Approved Download Folders UX & Local/Remote Clarity", () => {
  it("lets local DesktopUi pick and approve any folder directly inside AddTorrentSheet and defaults to defaultSavePath", async () => {
    const user = userEvent.setup();
    const onAdded = vi.fn();
    const onAuthorized = vi.fn();
    const transport = new MockControlTransport({
      mode: "ipc",
      scope: "DesktopUi",
      authenticated: true,
      approvedSaveRoots: ["C:\\Downloads", "D:\\Media"],
      pickDirectoryResult: "E:\\Games",
    });

    render(
      <AddTorrentSheet
        open={true}
        transport={transport}
        capabilities={getRbacCapabilities("DesktopUi")}
        approvedSaveRoots={["C:\\Downloads", "D:\\Media"]}
        defaultSavePath={"D:\\Media"}
        onApprovedRootAuthorized={onAuthorized}
        onAdded={onAdded}
        onClose={vi.fn()}
      />,
    );

    const note = screen.getByTestId("save-root-confinement-note");
    expect(note).toHaveTextContent(/Choose Folder\.\.\./i);
    expect(note).not.toHaveTextContent(/Remote sessions/i);

    const select = screen.getByLabelText("Save Folder") as HTMLSelectElement;
    expect(select.value).toBe("D:\\Media");

    await user.click(screen.getByTestId("add-torrent-pick-folder-btn"));
    await waitFor(() => {
      expect(select.value).toBe("E:\\Games");
    });
    expect(onAuthorized).toHaveBeenCalledWith("E:\\Games");

    const magnet = "magnet:?xt=urn:btih:0123456789abcdef0123456789abcdef01234567&dn=Sample";
    await user.type(screen.getByLabelText("Magnet URI"), magnet);
    await user.click(screen.getByTestId("submit-add-torrent-btn"));

    await waitFor(() => {
      expect(transport.addTorrentSpy).toHaveBeenCalledWith(
        expect.objectContaining({
          magnet,
          save_path: "E:\\Games",
        }),
      );
    });
    expect(onAdded).toHaveBeenCalled();
  });

  it("shows clear remote-session guidance and hides native folder picker on remote StandardRemote", () => {
    const transport = new MockControlTransport({
      mode: "https",
      scope: "StandardRemote",
      authenticated: true,
      approvedSaveRoots: ["/downloads", "/media/movies"],
    });

    render(
      <AddTorrentSheet
        open={true}
        transport={transport}
        capabilities={getRbacCapabilities("StandardRemote")}
        approvedSaveRoots={["/downloads", "/media/movies"]}
        onAdded={vi.fn()}
        onClose={vi.fn()}
      />,
    );

    expect(screen.queryByTestId("add-torrent-pick-folder-btn")).not.toBeInTheDocument();
    const note = screen.getByTestId("save-root-confinement-note");
    expect(note).toHaveTextContent(/Remote sessions can only save to approved download folders/i);
    expect(note).toHaveTextContent(/host PC/i);
  });

  it("adds, sets default, and removes approved download folders cleanly in Settings without dirty-state errors", async () => {
    const user = userEvent.setup();
    const transport = new MockControlTransport({
      mode: "ipc",
      scope: "DesktopUi",
      authenticated: true,
      approvedSaveRoots: ["C:\\Downloads", "D:\\Media"],
      pickDirectoryResult: "E:\\Archive",
      enableRemoveApprovedSaveRoot: true,
    });

    let currentDefault = "C:\\Downloads";
    const origUpdateAdminNetwork = transport.updateAdminNetwork.bind(transport);
    transport.updateAdminNetwork = vi.fn(async (settings) => {
      if (settings.defaultSavePath) {
        currentDefault = settings.defaultSavePath;
      }
      return origUpdateAdminNetwork(settings);
    });
    const origRemoveRoot = transport.removeApprovedSaveRoot?.bind(transport);
    if (origRemoveRoot) {
      transport.removeApprovedSaveRoot = vi.fn(async (targetPath: string) => {
        const updated = await origRemoveRoot(targetPath);
        if (updated && updated.length > 0 && !updated.includes(currentDefault)) {
          currentDefault = updated[0] ?? currentDefault;
        }
        return updated;
      });
    }
    (
      transport as MockControlTransport & {
        getAdminNetwork?: () => Promise<{
          network: Record<string, unknown>;
          default_save_path: string;
          approved_save_roots: string[];
          live_compartment: string;
          live_compartment_ready: boolean;
        }>;
      }
    ).getAdminNetwork = vi.fn(async () => ({
      network: {},
      default_save_path: currentDefault,
      approved_save_roots: [...transport.getSessionContext().approvedSaveRoots],
      live_compartment: "vpn_interface",
      live_compartment_ready: true,
    }));

    render(<App transport={transport} initialWizardOpen={false} initialView="settings" />);

    await user.click(screen.getByRole("tab", { name: "Downloads & Folders" }));

    expect(screen.getByText("Approved Download Folders")).toBeInTheDocument();
    expect(screen.queryByText("Approved Remote Folders")).not.toBeInTheDocument();

    // 1. Add Folder... approves immediately without leaving approvedSaveRoots dirty.
    const approvedRow = screen.getByTestId("setting-row-approvedSaveRoots");
    await waitFor(() => {
      expect(within(approvedRow).getByText("C:\\Downloads")).toBeInTheDocument();
    });
    await user.click(screen.getByTestId("settings-add-approved-folder-btn"));
    await waitFor(() => {
      expect(within(approvedRow).getByText("E:\\Archive")).toBeInTheDocument();
    });
    expect(approvedRow).not.toHaveClass("is-dirty");

    // 2. Choose Folder... on Default Download Folder updates the select and Apply saves only defaultSavePath.
    await user.click(screen.getByTestId("settings-pick-folder-btn"));
    const defaultSelect = screen.getByLabelText("Default Download Folder") as HTMLSelectElement;
    await waitFor(() => {
      expect(defaultSelect.value).toBe("E:\\Archive");
    });
    expect(screen.getByTestId("setting-row-defaultSavePath")).toHaveClass("is-dirty");
    expect(approvedRow).not.toHaveClass("is-dirty");

    await user.click(screen.getByRole("button", { name: /Apply Settings/i }));
    await waitFor(() => {
      expect(transport.updateAdminNetworkSpy).toHaveBeenCalledWith({
        defaultSavePath: "E:\\Archive",
      });
    });
    await waitFor(() => {
      expect(screen.getByTestId("setting-row-defaultSavePath")).not.toHaveClass("is-dirty");
    });
    expect(screen.queryByText(/cannot be edited as plain text/i)).not.toBeInTheDocument();

    // 3. Removing folders works until only 1 remains, then the remove button hides.
    await user.click(
      screen.getByRole("button", { name: "Remove approved download folder D:\\Media" }),
    );
    await waitFor(() => {
      expect(transport.removeApprovedSaveRootSpy).toHaveBeenCalledWith("D:\\Media");
      expect(within(approvedRow).queryByText("D:\\Media")).not.toBeInTheDocument();
    });

    await user.click(
      screen.getByRole("button", { name: "Remove approved download folder C:\\Downloads" }),
    );
    await waitFor(() => {
      expect(within(approvedRow).queryByText("C:\\Downloads")).not.toBeInTheDocument();
    });
    expect(screen.queryByTestId("settings-remove-approved-folder-btn")).not.toBeInTheDocument();
  });
});
