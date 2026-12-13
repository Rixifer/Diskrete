import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";
import App from "../App";
import { analyzeTorrentSafety, inspectFilenameSafety } from "../security/filenameSafety";
import { makeSyntheticTorrent, MockControlTransport } from "./mockTransport";

describe("Group 7: 3-Tier Context-Aware Safety, Local SHA-256/OS Scan & Luxurious UI Controls", () => {
  it("treats Setup.exe inside a software repack calmly while flagging executables hidden in media torrents", () => {
    const setupRep = inspectFilenameSafety("Setup.exe");
    const softwareSummary = analyzeTorrentSafety(
      "Demons Souls [DODI Repack]",
      [setupRep],
      ["Setup.exe", "data1.bin"],
    );
    expect(softwareSummary.profile).toBe("software");
    expect(softwareSummary.highRiskFiles).toHaveLength(0);
    expect(softwareSummary.routineSoftwareFiles).toHaveLength(1);

    const hiddenExeRep = inspectFilenameSafety("BonusCodec.exe");
    const mediaSummary = analyzeTorrentSafety(
      "Nature.Documentary.2026.1080p",
      [hiddenExeRep],
      ["Nature.Documentary.2026.mkv", "Subtitles.srt", "BonusCodec.exe"],
    );
    expect(mediaSummary.profile).toBe("media");
    expect(mediaSummary.highRiskFiles).toHaveLength(1);
    expect(mediaSummary.routineSoftwareFiles).toHaveLength(0);

    const disguisedMedia = analyzeTorrentSafety(
      "Nature.Documentary.2026.Setup.Repack.v1.0",
      [hiddenExeRep],
      ["Nature.Documentary.2026.mkv", "Subtitles.srt", "BonusCodec.exe"],
    );
    expect(disguisedMedia.profile).toBe("media");
    expect(disguisedMedia.highRiskFiles).toHaveLength(1);
  });

  it("displays SHA-256 digest, magic-byte mismatch alert, and 3-bucket scan verdicts in Inspector", async () => {
    const user = userEvent.setup();
    const t = makeSyntheticTorrent(50, { name: "Game-Repack-2026" });
    const transport = new MockControlTransport({
      scope: "Admin",
      authenticated: true,
      torrents: [t],
      filesByTorrent: {
        50: {
          id: 50,
          name: "Game-Repack-2026",
          total_size: 4096,
          piece_length: 16384,
          num_pieces: 1,
          sequential: false,
          metadata_known: true,
          header_pieces: [],
          files: [
            {
              file_index: 0,
              rel_path: "trailer.mp4",
              start_offset: 0,
              length: 2048,
              is_pad: false,
              stream_url: "/api/v1/torrents/50/stream/0",
            },
            {
              file_index: 1,
              rel_path: "Setup.exe",
              start_offset: 2048,
              length: 2048,
              is_pad: false,
              stream_url: "/api/v1/torrents/50/stream/1",
            },
          ],
        },
      },
      inspectByFile: {
        "50:0": {
          rel_path: "trailer.mp4",
          exists: true,
          bytes_on_disk: 2048,
          sha256_hex: "deadbeef".repeat(8),
          magic_kind: "Windows PE Executable (MZ)",
          magic_mismatch_warning:
            "Extension .mp4 claims media/document/archive content, but file header is Windows PE Executable (MZ)",
        },
      },
      scanByFile: {
        "50:1": {
          rel_path: "Setup.exe",
          engine: "Windows Defender",
          bucket: "pua_or_crack",
          threat_name: "HackTool:Win32/Crack!MTB",
          summary:
            "Windows Defender flagged 'HackTool:Win32/Crack!MTB' (HackTool/PUA/packer — common in cracks & repacks). File kept untouched; verify source before running.",
        },
      },
    });

    render(<App transport={transport} initialWizardOpen={false} />);

    // A repack hint cannot suppress the warning for an executable beside playable media.
    await user.click(screen.getByTestId("torrent-row-50"));
    await user.click(screen.getByRole("tab", { name: /Files & Stream/i }));

    const notice = screen.getByTestId("executable-warning-banner");
    expect(notice.className).toContain("danger-banner");
    expect(notice).toHaveTextContent(/Setup\.exe/);

    // Trigger Tier 3 local SHA-256 & magic-byte mismatch check on trailer.mp4.
    await user.click(screen.getByTestId("file-inspect-btn-0"));
    await waitFor(() => {
      expect(screen.getByTestId("file-inspect-result-0")).toHaveTextContent(
        "Magic-Byte Mismatch:",
      );
    });
    expect(screen.getByTestId("file-inspect-result-0")).toHaveTextContent("deadbeef".repeat(8));

    // Trigger Tier 2 non-destructive local OS scan on Setup.exe -> PUA / CRACK bucket.
    await user.click(screen.getByTestId("file-scan-btn-1"));
    await waitFor(() => {
      expect(screen.getByTestId("file-scan-result-1")).toHaveTextContent("PUA / CRACK");
    });
    expect(screen.getByTestId("file-scan-result-1")).toHaveTextContent(/common in cracks/i);
  });

  it("supports customizable accent glow palette and comfortable/compact density toggle", async () => {
    const user = userEvent.setup();
    const transport = new MockControlTransport({
      scope: "Admin",
      authenticated: true,
      torrents: [makeSyntheticTorrent(1)],
    });

    render(<App transport={transport} initialWizardOpen={false} />);

    const shell = screen.getByTestId("app-shell");
    expect(shell).toHaveAttribute("data-theme", "obsidian");
    expect(document.documentElement).toHaveAttribute("data-theme", "obsidian");
    expect(shell).toHaveAttribute("data-accent", "gold");
    expect(shell).toHaveAttribute("data-density", "compact");
    expect(screen.getByRole("columnheader", { name: /Actions/i })).toBeInTheDocument();
    expect(screen.queryByTestId("accent-swatch-emerald")).not.toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: /^Settings/i }));
    await user.click(screen.getByRole("tab", { name: "Appearance" }));

    for (const themeId of ["graphite", "midnight", "daylight", "obsidian"] as const) {
      await user.click(screen.getByTestId(`theme-option-${themeId}`));
      expect(shell).toHaveAttribute("data-theme", themeId);
      expect(document.documentElement).toHaveAttribute("data-theme", themeId);
    }

    await user.click(screen.getByTestId("accent-swatch-emerald"));
    expect(shell).toHaveAttribute("data-accent", "emerald");

    await user.click(screen.getByTestId("density-toggle-comfortable"));
    expect(shell).toHaveAttribute("data-density", "comfortable");

    await user.click(screen.getByTestId("density-toggle-compact"));
    expect(shell).toHaveAttribute("data-density", "compact");

    await user.click(screen.getByRole("button", { name: "Downloads" }));
    expect(screen.getByRole("columnheader", { name: /Actions/i })).toBeInTheDocument();
  });

  it("renders Tier-1 static warnings, encrypted peer visibility, and friendly busy notice on 429", async () => {
    const user = userEvent.setup();
    const t = makeSyntheticTorrent(51, {
      name: "ArchiveBundle",
      connected_peers: 6,
      encrypted_peers: 5,
    });
    const transport = new MockControlTransport({
      scope: "Admin",
      authenticated: true,
      torrents: [t],
      filesByTorrent: {
        51: {
          id: 51,
          name: "ArchiveBundle",
          total_size: 4096,
          piece_length: 16384,
          num_pieces: 1,
          sequential: false,
          metadata_known: true,
          header_pieces: [],
          files: [
            {
              file_index: 0,
              rel_path: "Launch.lnk",
              start_offset: 0,
              length: 1024,
              is_pad: false,
              stream_url: "/api/v1/torrents/51/stream/0",
            },
            {
              file_index: 1,
              rel_path: "Setup.exe",
              start_offset: 1024,
              length: 3072,
              is_pad: false,
              stream_url: "/api/v1/torrents/51/stream/1",
            },
          ],
        },
      },
      inspectByFile: {
        "51:0": {
          rel_path: "Launch.lnk",
          exists: true,
          bytes_on_disk: 1024,
          sha256_hex: "cafe1234".repeat(8),
          magic_kind: "Windows Shell Link (.lnk)",
          magic_mismatch_warning: null,
          static_warnings: ["Windows shortcut (.lnk) embeds suspicious target 'powershell'"],
        },
      },
    });
    transport.scanTorrentFile = async () => {
      throw new Error("429 rate_limited: slow down");
    };

    render(<App transport={transport} initialWizardOpen={false} />);

    await user.click(screen.getByTestId("torrent-row-51"));
    await user.click(screen.getByRole("tab", { name: /^Peers$/i }));
    expect(screen.getByTestId("inspector-encrypted-peers")).toHaveTextContent("5 / 6");

    await user.click(screen.getByRole("tab", { name: /Files & Stream/i }));
    await user.click(screen.getByTestId("file-inspect-btn-0"));
    await waitFor(() => {
      expect(screen.getByTestId("file-inspect-result-0")).toHaveTextContent(/powershell/i);
    });

    await user.click(screen.getByTestId("file-scan-btn-1"));
    await waitFor(() => {
      expect(screen.getByText(/currently busy/i)).toBeInTheDocument();
    });
  });

  it("hides power-user & conditional remote fields by default and renders interactive ? help popovers", async () => {
    const user = userEvent.setup();
    const transport = new MockControlTransport({
      scope: "Admin",
      authenticated: true,
    });

    render(<App transport={transport} initialWizardOpen={false} initialView="settings" />);

    // Active protection defaults strip reassures users immediately.
    expect(screen.getByTestId("protection-defaults-bar")).toHaveTextContent(/Zero Phone-Home/);

    // Power-user options (e.g. Stealth Fingerprint Mode) are hidden by default.
    expect(screen.queryByLabelText("Stealth Fingerprint Mode")).not.toBeInTheDocument();

    // Clicking the ? help button explains the setting in plain English.
    await user.click(screen.getByTestId("help-tip-strictKillSwitch"));
    const tooltip = screen.getByRole("tooltip");
    expect(tooltip).toHaveTextContent(/How it protects you:/i);
    expect(tooltip).toHaveTextContent(/never exposed/i);

    // Clicking Show Power-User Options reveals advanced settings.
    await user.click(screen.getByTestId("toggle-advanced-settings-btn"));
    expect(screen.getByLabelText("Stealth Fingerprint Mode")).toBeInTheDocument();

    // Remote Access LAN bind fields stay hidden until Local Network Remote Access is turned on.
    await user.click(screen.getByRole("tab", { name: "Remote Access & Pairing" }));
    expect(screen.queryByLabelText("Local Network IP Address")).not.toBeInTheDocument();
    await user.click(screen.getByLabelText(/Enable Local Network Remote Access/i));
    expect(screen.getByLabelText("Local Network IP Address")).toBeInTheDocument();
  });

  it("displays live privacy watchdog health chips, IPv6 leak warning, and mapped VPN port", async () => {
    const transport = new MockControlTransport({
      scope: "Admin",
      authenticated: true,
      privacyHealth: {
        compartment_mode: "vpn_interface",
        compartment_ready: true,
        dns_policy: "bound_doh",
        ipv6_leak_risk: true,
        encrypted_peers: 7,
        total_peers: 8,
        blocked_internal_peers: 2,
        vpn_nat_pmp_enabled: true,
        mapped_external_port: 41234,
      },
    });

    render(<App transport={transport} initialWizardOpen={false} />);

    await waitFor(() => {
      expect(screen.getByTestId("privacy-watchdog-row")).toBeInTheDocument();
    });
    const watchdogRow = screen.getByTestId("privacy-watchdog-row");
    expect(watchdogRow).toHaveTextContent(/Obfuscated/i);
    expect(watchdogRow).toHaveTextContent(/Blocked/i);
    expect(watchdogRow).toHaveTextContent(/Port/i);
    expect(watchdogRow).toHaveTextContent(/IPv6/i);
    expect(screen.getByTestId("watchdog-dns-chip")).toHaveTextContent(/Encrypted \(DoH\)/i);
    expect(screen.getByTestId("watchdog-enc-chip")).toHaveTextContent("7/8");
    expect(screen.getByTestId("watchdog-blocked-chip")).toHaveTextContent("2 local");
    expect(screen.getByTestId("watchdog-port-chip")).toHaveTextContent("41234");
    expect(screen.getByTestId("watchdog-ipv6-warn")).toHaveTextContent("Leak Risk");
  });

  it("renders magnet file preview checklist, defaults risky files unchecked, and starts selected download", async () => {
    const user = userEvent.setup();
    const previewTorrent = makeSyntheticTorrent(71, {
      name: "Nature.2026.1080p",
      paused: true,
      metadata_known: true,
      awaiting_file_selection: true,
    });
    const transport = new MockControlTransport({
      scope: "Admin",
      authenticated: true,
      torrents: [previewTorrent],
      filesByTorrent: {
        71: {
          id: 71,
          name: "Nature.2026.1080p",
          total_size: 2048,
          piece_length: 16384,
          num_pieces: 1,
          sequential: false,
          metadata_known: true,
          header_pieces: [0],
          files: [
            {
              file_index: 0,
              rel_path: "Nature.2026.mkv",
              start_offset: 0,
              length: 1024,
              is_pad: false,
              stream_url: "/api/v1/torrents/71/stream/0",
            },
            {
              file_index: 1,
              rel_path: "CodecInstaller.exe",
              start_offset: 1024,
              length: 1024,
              is_pad: false,
              stream_url: "/api/v1/torrents/71/stream/1",
            },
          ],
        },
      },
    });

    render(<App transport={transport} initialWizardOpen={false} />);

    await waitFor(() => {
      expect(screen.getByText("Nature.2026.1080p")).toBeInTheDocument();
    });
    await user.click(screen.getByText("Nature.2026.1080p"));

    await waitFor(() => {
      expect(screen.getByTestId("magnet-preview-card")).toBeInTheDocument();
    });
    const safeCb = screen.getByTestId("preview-file-checkbox-0") as HTMLInputElement;
    const riskyCb = screen.getByTestId("preview-file-checkbox-1") as HTMLInputElement;
    expect(safeCb.checked).toBe(true);
    expect(riskyCb.checked).toBe(false);

    await user.click(screen.getByTestId("start-selected-download-btn"));
    await waitFor(() => {
      expect(transport.selectTorrentFilesSpy).toHaveBeenCalledWith(71, {
        selected_indices: [0],
        resume: true,
      });
    });
  });

  it("displays quarantine alert banner and allows Admin release to library", async () => {
    const user = userEvent.setup();
    const quarantined = makeSyntheticTorrent(72, {
      name: "SuspectPackage",
      paused: false,
      is_finished: true,
      quarantine_reason: "movie.mkv: Windows PE Executable (MZ) disguised with benign extension",
    });
    const transport = new MockControlTransport({
      scope: "Admin",
      authenticated: true,
      torrents: [quarantined],
    });

    render(<App transport={transport} initialWizardOpen={false} />);

    await waitFor(() => {
      expect(screen.getByText("SuspectPackage")).toBeInTheDocument();
    });
    await user.click(screen.getByText("SuspectPackage"));

    const banner = await screen.findByTestId("quarantine-alert-banner");
    expect(banner).toHaveTextContent(/Windows PE Executable \(MZ\)/i);

    await user.click(screen.getByTestId("release-quarantine-btn"));
    await waitFor(() => {
      expect(transport.releaseTorrentQuarantineSpy).toHaveBeenCalledWith(72);
    });
  });
});
