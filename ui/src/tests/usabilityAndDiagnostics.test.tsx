import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";
import App from "../App";
import { makeSyntheticTorrent, MockControlTransport } from "./mockTransport";
import {
  groupFilesByDirectory,
  matchesFileCategory,
  matchesFileFilter,
} from "../utils/fileFilter";
import { buildCompletionNotificationContent } from "../utils/notifications";
import {
  buildNightlyGrid,
  buildWorkdayGrid,
  localHourGridToUtc,
  utcHourGridToLocal,
} from "../utils/scheduleGrid";

describe("File filters, schedule timezone grid, and notification privacy masking", () => {
  it("matches globs, negative excludes, file categories, and groups directories deterministically", () => {
    expect(matchesFileFilter("Season 1/Episode.01.1080p.mkv", "*.mkv !*sample*")).toBe(true);
    expect(matchesFileFilter("Season 1/Sample.1080p.mkv", "*.mkv !*sample*")).toBe(false);
    expect(matchesFileFilter("Extras/Trailer.mp4", "*.mkv, *.mp4")).toBe(true);
    expect(matchesFileFilter("Notes/readme.txt", "*.mkv, *.mp4")).toBe(false);

    expect(matchesFileCategory("movie.mkv", false, "video")).toBe(true);
    expect(matchesFileCategory("track.flac", false, "audio")).toBe(true);
    expect(matchesFileCategory("subs/en.srt", false, "subtitles")).toBe(true);
    expect(matchesFileCategory("codec.exe", true, "risky")).toBe(true);
    expect(matchesFileCategory("movie.mkv", false, "risky")).toBe(false);

    const groups = groupFilesByDirectory([
      { rel_path: "Sub/b.srt" },
      { rel_path: "root.nfo" },
      { rel_path: "Sub/a.mkv" },
    ]);
    expect(groups.map((g) => g.dirKey)).toEqual(["", "Sub"]);
    expect(groups[1]?.files).toHaveLength(2);
  });

  it("round-trips 168-hour weekly schedule grids across UTC and local offsets", () => {
    const nightly = buildNightlyGrid();
    expect(nightly.filter(Boolean)).toHaveLength(49);
    const workday = buildWorkdayGrid();
    expect(workday.filter(Boolean)).toHaveLength(40);

    for (const tzOffset of [-540, 0, 300, 480]) {
      const utc = localHourGridToUtc(workday, tzOffset);
      expect(utc).toHaveLength(168);
      const back = utcHourGridToLocal(utc, tzOffset);
      expect(back).toEqual(workday);
    }
  });

  it("masks torrent titles in completion notifications by default and BiDi-escapes when unmasked", () => {
    const masked = buildCompletionNotificationContent("Sensitive-Title-\u{202E}fdp.exe", true);
    expect(masked.title).toBe("Diskrete");
    expect(masked.body).toBe("A download has completed.");
    expect(masked.title).not.toContain("Sensitive");
    expect(masked.body).not.toContain("Sensitive");

    const unmasked = buildCompletionNotificationContent("Readme\u{202E}fdp.exe", false);
    expect(unmasked.title).toBe("Download Complete");
    expect(unmasked.body).toContain("[U+202E:RLO]");
  });
});

describe("Interactive file filtering, Command Palette, bandwidth schedule, and redacted diagnostics UI", () => {
  it("consumes server safety verdicts, supports category pills, glob filtering, and Select Matching", async () => {
    const user = userEvent.setup();
    const t = makeSyntheticTorrent(71, {
      name: "Nature-Series-2026",
      paused: true,
      metadata_known: true,
      awaiting_file_selection: true,
    });
    const transport = new MockControlTransport({
      scope: "Admin",
      authenticated: true,
      torrents: [t],
      filesByTorrent: {
        71: {
          id: 71,
          name: "Nature-Series-2026",
          total_size: 2_048_000_000,
          piece_length: 16384,
          num_pieces: 100,
          sequential: false,
          metadata_known: true,
          header_pieces: [0],
          safety_profile: "media",
          files: [
            {
              file_index: 0,
              rel_path: "Episodes/ep1.mkv",
              start_offset: 0,
              length: 1_000_000_000,
              is_pad: false,
              stream_url: "/api/v1/torrents/71/stream/0",
              safety: {
                safe_display_name: "Episodes/ep1.mkv",
                has_dangerous_extension: false,
                matched_extension: null,
                has_double_extension_spoof: false,
                has_bidi_override: false,
                is_flagged: false,
                risk_level: "safe",
                default_selected: true,
                reasons: [],
              },
            },
            {
              file_index: 1,
              rel_path: "Episodes/ep2-sample.mkv",
              start_offset: 1_000_000_000,
              length: 50_000_000,
              is_pad: false,
              stream_url: "/api/v1/torrents/71/stream/1",
              safety: {
                safe_display_name: "Episodes/ep2-sample.mkv",
                has_dangerous_extension: false,
                matched_extension: null,
                has_double_extension_spoof: false,
                has_bidi_override: false,
                is_flagged: false,
                risk_level: "safe",
                default_selected: true,
                reasons: [],
              },
            },
            {
              file_index: 2,
              rel_path: "Bonus/Codec.mkv.exe",
              start_offset: 1_050_000_000,
              length: 2048,
              is_pad: false,
              stream_url: "/api/v1/torrents/71/stream/2",
              safety: {
                safe_display_name: "Bonus/Codec.mkv.exe",
                has_dangerous_extension: true,
                matched_extension: ".exe",
                has_double_extension_spoof: true,
                has_bidi_override: false,
                is_flagged: true,
                risk_level: "high_risk",
                default_selected: false,
                reasons: ["Double-extension spoofing detected (.mkv.exe)"],
              },
            },
          ],
        },
      },
    });

    render(<App transport={transport} initialWizardOpen={false} />);

    await waitFor(() => {
      expect(screen.getByTestId("torrent-row-71")).toBeInTheDocument();
    });
    await user.click(screen.getByTestId("torrent-row-71"));

    await waitFor(() => {
      expect(screen.getByTestId("preview-safety-profile-note")).toHaveTextContent(
        "Media profile · 1 risky file unchecked by default",
      );
    });

    // Server default_selected: false keeps Codec.mkv.exe unchecked initially.
    expect((screen.getByTestId("preview-file-checkbox-0") as HTMLInputElement).checked).toBe(true);
    expect((screen.getByTestId("preview-file-checkbox-1") as HTMLInputElement).checked).toBe(true);
    expect((screen.getByTestId("preview-file-checkbox-2") as HTMLInputElement).checked).toBe(false);

    // Filter with glob excluding sample files and deselect only matching.
    const previewGlob = screen.getByTestId("preview-file-glob-input");
    await user.type(previewGlob, "*.mkv !*sample*");
    expect(screen.getByTestId("preview-file-checkbox-0")).toBeInTheDocument();
    expect(screen.queryByTestId("preview-file-checkbox-1")).not.toBeInTheDocument();

    await user.click(screen.getByTestId("preview-deselect-matching-btn"));
    expect((screen.getByTestId("preview-file-checkbox-0") as HTMLInputElement).checked).toBe(false);

    // Clear filter and switch to Files & Stream tab -> test Risky category pill.
    await user.clear(previewGlob);
    await user.click(screen.getByRole("tab", { name: /Files & Stream/i }));
    await user.click(screen.getByTestId("files-cat-risky"));
    expect(screen.getByTestId("file-entry-2")).toBeInTheDocument();
    expect(screen.queryByTestId("file-entry-0")).not.toBeInTheDocument();
  });

  it("opens Ctrl+K Command Palette with keyboard navigation, RBAC gating, and torrent jump", async () => {
    const user = userEvent.setup();
    const transport = new MockControlTransport({
      scope: "Admin",
      authenticated: true,
      torrents: [makeSyntheticTorrent(12, { name: "Debian-13-Live.iso" })],
    });

    render(<App transport={transport} initialWizardOpen={false} />);
    await waitFor(() => {
      expect(screen.getByTestId("torrent-row-12")).toBeInTheDocument();
    });

    await user.keyboard("{Control>}k{/Control}");
    await waitFor(() => {
      expect(screen.getByTestId("command-palette-dialog")).toBeInTheDocument();
    });

    const input = screen.getByTestId("command-palette-input");
    await user.type(input, "Debian");
    expect(screen.getByTestId("command-torrent-12")).toBeInTheDocument();
    await user.keyboard("{ArrowDown}{ArrowUp}{Enter}");

    await waitFor(() => {
      expect(screen.queryByTestId("command-palette-dialog")).not.toBeInTheDocument();
      expect(screen.getByTestId("inspector-panel")).toHaveTextContent("Debian-13-Live.iso");
    });

    // ReadOnly users must never see Admin-only palette actions (e.g. Export Redacted Diagnostics).
    const roTransport = new MockControlTransport({ scope: "ReadOnly", authenticated: true });
    render(<App transport={roTransport} initialWizardOpen={false} />);
    const openBtns = screen.getAllByTestId("open-command-palette-btn");
    await user.click(openBtns[openBtns.length - 1]!);
    expect(screen.queryByTestId("command-option-export-diagnostics")).not.toBeInTheDocument();
    expect(screen.queryByTestId("command-option-debug-logs")).not.toBeInTheDocument();
    expect(screen.queryByTestId("command-option-speed-balanced")).not.toBeInTheDocument();
  });

  it("saves speed presets, 168-hour schedule, tray/notification prefs, and exports redacted diagnostics", async () => {
    const user = userEvent.setup();
    const transport = new MockControlTransport({
      scope: "Admin",
      authenticated: true,
    });

    render(<App transport={transport} initialWizardOpen={false} initialView="settings" />);

    await user.click(screen.getByRole("tab", { name: "Speed & Queue" }));
    await user.click(screen.getByTestId("speed-preset-balanced"));
    await waitFor(() => {
      expect(transport.updateAutomationScheduleSpy).toHaveBeenCalledWith({
        manual_override: false,
        normal_limits: { download_kib_s: 5120, upload_kib_s: 1024 },
      });
    });

    await user.click(screen.getByTestId("schedule-enabled-checkbox"));
    await user.click(screen.getByTestId("schedule-cell-0-1"));
    await user.click(screen.getByTestId("save-schedule-btn"));
    await waitFor(() => {
      const lastCall =
        transport.updateAutomationScheduleSpy.mock.calls[
          transport.updateAutomationScheduleSpy.mock.calls.length - 1
        ]?.[0];
      expect(lastCall?.enabled).toBe(true);
      expect(lastCall?.hour_grid_utc).toHaveLength(168);
    });

    await user.click(screen.getByRole("tab", { name: "Appearance" }));
    await user.click(screen.getByTestId("pref-close-to-tray"));
    await user.click(screen.getByTestId("pref-mask-notification-titles"));

    const anchorClickSpy = vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(() => {});
    try {
      await user.click(screen.getByTestId("export-diagnostics-btn"));
      await waitFor(() => {
        expect(transport.getDiagnosticsSpy).toHaveBeenCalledTimes(1);
        expect(anchorClickSpy).toHaveBeenCalledTimes(1);
      });
    } finally {
      anchorClickSpy.mockRestore();
    }
  });

  it("opens Debug Mode & Live Logs modal, toggles live mode, filters, and clears logs", async () => {
    const user = userEvent.setup();
    const transport = new MockControlTransport({
      scope: "Admin",
      authenticated: true,
    });
    transport.debugLogLines = [
      "1700000001000 [core] transfer tick id=1 state=downloading progress=12/100 left=880000B dl=524288B/s ul=0B/s peers=2",
      "1700000002000 [core] tracker announce err id=1 url=https://t.example/announce?passkey=[REDACTED] err=timeout",
      "1700000003000 [core] dht discovered peers id=1 count=6",
    ];

    render(<App transport={transport} initialWizardOpen={false} initialView="settings" />);

    await user.click(screen.getByTestId("open-debug-logs-btn"));
    expect(screen.getByTestId("debug-logs-modal")).toBeInTheDocument();

    const toggle = screen.getByTestId("debug-mode-toggle") as HTMLInputElement;
    expect(toggle.checked).toBe(false);
    await user.click(toggle);
    await waitFor(() => {
      expect(transport.setDebugModeSpy).toHaveBeenCalledWith(true);
      expect(screen.getByTestId("debug-mode-status-pill")).toHaveTextContent(/Recording Live/i);
    });

    // Category filter isolates errors vs transfer lines.
    await user.click(screen.getByTestId("debug-cat-errors"));
    expect(screen.getByTestId("debug-logs-viewport")).toHaveTextContent(/tracker announce err/i);
    expect(screen.getByTestId("debug-logs-viewport")).not.toHaveTextContent(/transfer tick id=1/i);

    // Reset category and test search filter.
    await user.click(screen.getByTestId("debug-cat-all"));
    await user.type(screen.getByTestId("debug-logs-search-input"), "dht discovered");
    expect(screen.getByTestId("debug-logs-viewport")).toHaveTextContent(/dht discovered peers/i);
    expect(screen.getByTestId("debug-logs-viewport")).not.toHaveTextContent(/tracker announce err/i);

    await user.clear(screen.getByTestId("debug-logs-search-input"));
    await user.click(screen.getByTestId("debug-logs-clear-btn"));
    await waitFor(() => {
      expect(transport.clearDebugLogsSpy).toHaveBeenCalledTimes(1);
    });
  });
});
