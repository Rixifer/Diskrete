import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";
import App from "../App";
import { PhonePairingModal } from "../components/PhonePairingModal";
import { TrackerManagerModal } from "../components/TrackerManagerModal";
import { inspectFilenameSafety } from "../security/filenameSafety";
import { getRbacCapabilities } from "../security/rbac";
import { sanitizeStreamUrl } from "../security/urlSafety";
import type { BtDesktopBridge } from "../transport/ControlTransport";
import { makeSyntheticTorrent, MockControlTransport } from "./mockTransport";

describe("Group 2: XSS Safety & Executable / Double-Extension / BiDi Spoof Banners", () => {
  it("escapes hostile HTML/script torrent metadata and blocks javascript:/data: stream URLs", async () => {
    const user = userEvent.setup();
    const markerWindow = window as unknown as Record<string, unknown>;
    delete markerWindow.__xssTriggered;

    const hostileName = '<script>window.__xssTriggered=1</script><img src="x" onerror="window.__xssTriggered=2">';
    const hostileSavePath = '"><svg onload="window.__xssTriggered=3">';
    const torrent = makeSyntheticTorrent(10, {
      name: hostileName,
      save_path: hostileSavePath,
    });

    const transport = new MockControlTransport({
      scope: "Admin",
      authenticated: true,
      torrents: [torrent],
      filesByTorrent: {
        10: {
          id: 10,
          name: hostileName,
          total_size: 4096,
          piece_length: 16384,
          num_pieces: 1,
          sequential: false,
          metadata_known: true,
          header_pieces: [0],
          files: [
            {
              file_index: 0,
              rel_path: "video.mp4",
              start_offset: 0,
              length: 2048,
              is_pad: false,
              stream_url: "javascript:alert(1)",
            },
            {
              file_index: 1,
              rel_path: "safe.mkv",
              start_offset: 2048,
              length: 2048,
              is_pad: false,
              stream_url: "/api/v1/torrents/10/stream/1",
            },
          ],
        },
      },
    });

    const { container } = render(<App transport={transport} initialWizardOpen={false} />);

    // Hostile payload is rendered strictly as text; zero injected <script> or <img> elements.
    expect(container.querySelector("script")).toBeNull();
    expect(container.querySelector("img")).toBeNull();
    expect(markerWindow.__xssTriggered).toBeUndefined();
    expect(screen.getByText(hostileName)).toBeInTheDocument();

    // Select torrent and switch to Files & Stream tab.
    await user.click(screen.getByTestId("torrent-row-10"));
    await user.click(screen.getByRole("tab", { name: /Files & Stream/i }));

    // Attempting to trigger javascript: stream URL must fail closed and show alert.
    const streamButtons = screen.getAllByRole("button", { name: /Stream/i });
    await user.click(streamButtons[0]!);
    expect(screen.getByTestId("stream-url-error")).toHaveTextContent(/Blocked unsafe stream URL/i);
    expect(screen.queryByTestId("stream-player-box")).not.toBeInTheDocument();

    // Safe /api/v1/ stream URL succeeds.
    await user.click(streamButtons[1]!);
    expect(screen.getByTestId("stream-player-box")).toBeInTheDocument();
    const videoEl = container.querySelector("video");
    expect(videoEl?.getAttribute("src")).toBe("/api/v1/torrents/10/stream/1");

    // Unit-level verification of obfuscated schemes.
    expect(sanitizeStreamUrl("java\nscript:alert(1)")).toBeNull();
    expect(sanitizeStreamUrl("data:text/html,<script>alert(1)</script>")).toBeNull();
    expect(sanitizeStreamUrl("vbscript:msgbox")).toBeNull();
    expect(sanitizeStreamUrl("//evil.example/stream")).toBeNull();
    expect(sanitizeStreamUrl("https://evil.example/api/v1/torrents/10/stream/1")).toBeNull();
    expect(sanitizeStreamUrl("http://remote.example/api/v1/torrents/10/stream/1", true)).toBeNull();
    expect(sanitizeStreamUrl("/api/v1/torrents/10/stream/1")).toBe("/api/v1/torrents/10/stream/1");
    expect(sanitizeStreamUrl("diskrete-stream://localhost/api/v1/torrents/10/stream/1")).toBeNull();
    expect(sanitizeStreamUrl("http://diskrete-stream.localhost/api/v1/torrents/10/stream/1")).toBeNull();
    expect(sanitizeStreamUrl("diskrete-stream://localhost/api/v1/torrents/10/stream/1", true)).toBe(
      "diskrete-stream://localhost/api/v1/torrents/10/stream/1",
    );
    expect(sanitizeStreamUrl("http://diskrete-stream.localhost/api/v1/torrents/10/stream/1", true)).toBe(
      "http://diskrete-stream.localhost/api/v1/torrents/10/stream/1",
    );
    expect(sanitizeStreamUrl("diskrete-stream://evil.example/api/v1/torrents/10/stream/1", true)).toBeNull();
    expect(sanitizeStreamUrl("http://diskrete-stream.evil.com/api/v1/torrents/10/stream/1", true)).toBeNull();
    expect(sanitizeStreamUrl("http://diskrete-stream.localhost:8080/api/v1/torrents/10/stream/1", true)).toBeNull();
    expect(sanitizeStreamUrl("diskrete-stream://localhost/api/v1/torrents/10/stream/1?token=1", true)).toBeNull();
    expect(sanitizeStreamUrl("http://diskrete-stream.localhost/api/v1/torrents/10/stream/1#x", true)).toBeNull();
    // Reject embedded credentials and unpinned third-party https:// stream URLs.
    expect(sanitizeStreamUrl("https://evil.example/api/v1/torrents/10/stream/1", true)).toBeNull();
    expect(
      sanitizeStreamUrl(
        "https://user:pass@daemon.local:8443/api/v1/torrents/10/stream/1",
        true,
        "https://daemon.local:8443",
      ),
    ).toBeNull();
    expect(
      sanitizeStreamUrl(
        "https://evil.example:8443/api/v1/torrents/10/stream/1",
        true,
        "https://daemon.local:8443",
      ),
    ).toBeNull();
    expect(
      sanitizeStreamUrl(
        "https://daemon.local:8443/api/v1/torrents/10/stream/1",
        true,
        "https://daemon.local:8443",
      ),
    ).toBe("https://daemon.local:8443/api/v1/torrents/10/stream/1");
  });

  it("displays warning banner, per-file badges, and revealed BiDi markers for exe/double-ext/BiDi files", async () => {
    const user = userEvent.setup();
    const bidiRloName = "invoice_\u202Ecod.exe";
    const doubleExtName = "monthly_report.pdf.exe";
    const scriptName = "setup.ps1";

    const repBidi = inspectFilenameSafety(bidiRloName);
    expect(repBidi.isFlagged).toBe(true);
    expect(repBidi.hasBidiOverride).toBe(true);
    expect(repBidi.hasDangerousExtension).toBe(true);
    expect(repBidi.safeDisplayName).toContain("[U+202E:RLO]");
    expect(repBidi.safeDisplayName).not.toContain("\u202E");

    const repDouble = inspectFilenameSafety(doubleExtName);
    expect(repDouble.hasDoubleExtensionSpoof).toBe(true);
    expect(repDouble.matchedExtension).toBe(".exe");

    const torrent = makeSyntheticTorrent(20, { name: "Suspicious-Bundle" });
    const transport = new MockControlTransport({
      scope: "Admin",
      authenticated: true,
      torrents: [torrent],
      filesByTorrent: {
        20: {
          id: 20,
          name: "Suspicious-Bundle",
          total_size: 4096,
          piece_length: 16384,
          num_pieces: 1,
          sequential: false,
          metadata_known: true,
          header_pieces: [],
          files: [
            {
              file_index: 0,
              rel_path: bidiRloName,
              start_offset: 0,
              length: 1024,
              is_pad: false,
              stream_url: "/api/v1/torrents/20/stream/0",
            },
            {
              file_index: 1,
              rel_path: doubleExtName,
              start_offset: 1024,
              length: 1024,
              is_pad: false,
              stream_url: "/api/v1/torrents/20/stream/1",
            },
            {
              file_index: 2,
              rel_path: scriptName,
              start_offset: 2048,
              length: 1024,
              is_pad: false,
              stream_url: "/api/v1/torrents/20/stream/2",
            },
          ],
        },
      },
    });

    render(<App transport={transport} initialWizardOpen={false} />);
    await user.click(screen.getByTestId("torrent-row-20"));
    await user.click(screen.getByRole("tab", { name: /Files & Stream/i }));

    const banner = screen.getByTestId("executable-warning-banner");
    expect(banner).toHaveTextContent(/Spoofed Unicode BiDi override/i);
    expect(banner).toHaveTextContent("[U+202E:RLO]");

    expect(screen.getByTestId("file-badge-bidi-0")).toHaveTextContent("BIDI SPOOF");
    expect(screen.getByTestId("file-badge-double-1")).toHaveTextContent("DOUBLE EXT");
    expect(screen.getByTestId("file-badge-exe-2")).toHaveTextContent("EXE (.ps1)");

    // Raw U+202E must never remain unescaped inside the rendered file row.
    const row0 = screen.getByTestId("file-entry-0");
    expect(row0.textContent).toContain("[U+202E:RLO]");
    expect(row0.textContent).not.toContain("\u202E");

    // [M17] ISO/IMG/DLL disk-image & binary extensions flagged; U+061C & zero-width chars revealed.
    const isoImgRep = inspectFilenameSafety("installer.iso");
    expect(isoImgRep.isFlagged).toBe(true);
    expect(isoImgRep.hasDangerousExtension).toBe(true);
    expect(isoImgRep.matchedExtension).toBe(".iso");

    const diskDoubleRep = inspectFilenameSafety("photo.iso.exe");
    expect(diskDoubleRep.isFlagged).toBe(true);
    expect(diskDoubleRep.hasDangerousExtension).toBe(true);

    const imgRep = inspectFilenameSafety("firmware.img");
    expect(imgRep.isFlagged).toBe(true);
    expect(imgRep.hasDangerousExtension).toBe(true);

    const dllRep = inspectFilenameSafety("plugin.dll");
    expect(dllRep.isFlagged).toBe(true);

    const almZwsRep = inspectFilenameSafety("readme\u061C_\u200B\u200C\u200D\u2060\uFEFF.txt");
    expect(almZwsRep.isFlagged).toBe(true);
    expect(almZwsRep.hasBidiOverride).toBe(true);
    expect(almZwsRep.safeDisplayName).toContain("[U+061C:ALM]");
    expect(almZwsRep.safeDisplayName).toContain("[U+200B:ZWSP]");
    expect(almZwsRep.safeDisplayName).toContain("[U+200D:ZWJ]");
    expect(almZwsRep.safeDisplayName).toContain("[U+2060:WJ]");
    expect(almZwsRep.safeDisplayName).toContain("[U+FEFF:BOM]");
    expect(almZwsRep.safeDisplayName).not.toContain("\u061C");
    expect(almZwsRep.safeDisplayName).not.toContain("\u200B");
  });

  it("handles Show in Folder bridge revealPath resolution and rejection toasts cleanly", async () => {
    const user = userEvent.setup();
    const torrent = makeSyntheticTorrent(30, {
      name: "Media Release",
      save_path: "/downloads/media",
    });
    const transport = new MockControlTransport({
      scope: "DesktopUi",
      authenticated: true,
      torrents: [torrent],
    });
    const revealPath = vi
      .fn<(path: string) => Promise<void>>()
      .mockResolvedValueOnce(undefined)
      .mockRejectedValueOnce(new Error("outside approved save folders"));

    const mockBridge: BtDesktopBridge = {
      request: async <T = unknown>() => ({ status: 200, data: {} as T }),
      subscribeDeltaSync: () => () => {},
      revealPath,
    };
    window.__BT_DESKTOP_BRIDGE__ = mockBridge;

    try {
      render(<App transport={transport} initialWizardOpen={false} />);
      await user.click(screen.getByTestId("torrent-row-30"));
      const revealBtn = screen.getByRole("button", { name: "Show in Folder" });

      await user.click(revealBtn);
      await waitFor(() => {
        expect(screen.getByText(/Opened \/downloads\/media/i)).toBeInTheDocument();
      });

      await user.click(revealBtn);
      await waitFor(() => {
        expect(
          screen.getByText(/Could not open folder: outside approved save folders/i),
        ).toBeInTheDocument();
      });
      expect(revealPath).toHaveBeenCalledTimes(2);
      expect(revealPath).toHaveBeenCalledWith("/downloads/media");
    } finally {
      delete window.__BT_DESKTOP_BRIDGE__;
    }
  });

  it("clears ephemeral pairing secrets and tracker passkeys when modals close", async () => {
    const user = userEvent.setup();
    const transport = new MockControlTransport({ scope: "Admin", authenticated: true });
    const caps = getRbacCapabilities("Admin");

    const { rerender, unmount } = render(
      <PhonePairingModal
        open={true}
        transport={transport}
        capabilities={caps}
        onClose={vi.fn()}
      />,
    );

    const mintBtn = screen.getByRole("button", { name: /Create Token/i });
    await user.click(mintBtn);
    await waitFor(() => {
      expect(screen.getByTestId("minted-token-secret")).toBeInTheDocument();
    });
    await user.click(screen.getByTestId("generate-qr-btn"));
    await waitFor(() => {
      expect(screen.getByTestId("qr-ticket-box")).toBeInTheDocument();
    });

    rerender(
      <PhonePairingModal
        open={false}
        transport={transport}
        capabilities={caps}
        onClose={vi.fn()}
      />,
    );
    rerender(
      <PhonePairingModal
        open={true}
        transport={transport}
        capabilities={caps}
        onClose={vi.fn()}
      />,
    );
    expect(screen.queryByTestId("minted-token-secret")).toBeNull();
    expect(screen.queryByTestId("qr-ticket-box")).toBeNull();
    unmount();

    const trackerModal = render(
      <TrackerManagerModal
        open={true}
        transport={transport}
        capabilities={caps}
        onClose={vi.fn()}
      />,
    );
    await user.click(screen.getByTestId("tracker-tab-batch"));
    await user.click(screen.getByTestId("batch-op-rotate_passkey"));
    const passkeyInput = screen.getByTestId("batch-new-passkey-input") as HTMLInputElement;
    await user.type(passkeyInput, "super-secret-passkey-999");
    expect(passkeyInput.value).toBe("super-secret-passkey-999");

    trackerModal.rerender(
      <TrackerManagerModal
        open={false}
        transport={transport}
        capabilities={caps}
        onClose={vi.fn()}
      />,
    );
    trackerModal.rerender(
      <TrackerManagerModal
        open={true}
        transport={transport}
        capabilities={caps}
        onClose={vi.fn()}
      />,
    );
    await user.click(screen.getByTestId("tracker-tab-batch"));
    await user.click(screen.getByTestId("batch-op-rotate_passkey"));
    const reopenedInput = screen.getByTestId("batch-new-passkey-input") as HTMLInputElement;
    expect(reopenedInput.value).toBe("");
    trackerModal.unmount();
  });
});
