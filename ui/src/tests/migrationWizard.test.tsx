import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";
import App from "../App";
import { MockControlTransport } from "./mockTransport";

describe("Desktop Migration Wizard UI", () => {
  it("runs the 3-step migration flow, preserves form state on Back, and escapes BiDi names", async () => {
    const user = userEvent.setup();
    const transport = new MockControlTransport({
      scope: "DesktopUi",
      authenticated: true,
      enableDesktopMigration: true,
      pickImportSourceResult: "C:\\Users\\Alice\\AppData\\Local\\qBittorrent",
      migrationPreviewResult: {
        detected_kind: "qbittorrent",
        source_dir: "C:\\Users\\Alice\\AppData\\Local\\qBittorrent",
        total_found: 2,
        ready_count: 1,
        missing_path_count: 0,
        already_exists_count: 1,
        error_count: 0,
        private_count: 1,
        unique_save_roots: ["/nas/media"],
        categories: [
          {
            name: "movies",
            original_save_path: "/data/movies",
            remapped_save_path: "/nas/media",
          },
        ],
        items: [
          {
            index: 0,
            source_kind: "qbittorrent",
            info_hash_hex: "11".repeat(20),
            name: "Ubuntu\u202Etxt.iso",
            is_private: true,
            total_size: 1_048_576,
            piece_count: 64,
            have_pieces: 64,
            original_save_path: "/data/movies",
            remapped_save_path: "/nas/media",
            save_path_exists: true,
            payload_present: true,
            paused: false,
            sequential: false,
            category: "movies",
            tags: ["linux"],
            uploaded_bytes: 2_048,
            downloaded_bytes: 1_048_576,
            file_remap_count: 0,
            action: "import_ready",
            warnings: [],
            error: null,
          },
          {
            index: 1,
            source_kind: "qbittorrent",
            info_hash_hex: "22".repeat(20),
            name: "Already-Seeded.iso",
            is_private: false,
            total_size: 2_097_152,
            piece_count: 128,
            have_pieces: 128,
            original_save_path: "/data/movies",
            remapped_save_path: "/nas/media",
            save_path_exists: true,
            payload_present: true,
            paused: false,
            sequential: false,
            category: null,
            tags: [],
            uploaded_bytes: 0,
            downloaded_bytes: 2_097_152,
            file_remap_count: 0,
            action: "already_exists",
            warnings: [],
            error: null,
          },
        ],
        truncated: false,
      },
      migrationExecuteResult: {
        detected_kind: "qbittorrent",
        total_scanned: 2,
        imported_count: 1,
        paused_missing_count: 0,
        skipped_duplicates: 1,
        skipped_errors: 0,
        categories_merged: 1,
        approved_roots_added: 1,
        total_lazy_verify_pieces: 64,
        warnings: [],
        errors: [],
      },
    });

    render(<App transport={transport} initialWizardOpen={false} initialView="settings" />);

    await user.click(screen.getByRole("tab", { name: "Downloads & Save Roots" }));
    await user.click(screen.getByTestId("open-migration-wizard-btn"));

    await waitFor(() => {
      expect(screen.getByTestId("migration-wizard-dialog")).toBeInTheDocument();
    });

    await user.click(screen.getByTestId("migration-radio-qbittorrent"));
    await user.click(screen.getByTestId("migration-pick-source-btn"));
    await waitFor(() => {
      expect(transport.pickImportSourceSpy).toHaveBeenCalledWith("qbittorrent");
    });

    await user.click(screen.getByTestId("migration-add-remap-btn"));
    await user.type(screen.getByTestId("migration-remap-from-0"), "/data");
    await user.type(screen.getByTestId("migration-remap-to-0"), "/nas");

    await user.click(screen.getByTestId("migration-preview-submit-btn"));

    await waitFor(() => {
      expect(screen.getByTestId("migration-preview-table")).toBeInTheDocument();
    });
    expect(transport.previewMigrationSpy).toHaveBeenCalledWith(
      "C:\\Users\\Alice\\AppData\\Local\\qBittorrent",
      expect.objectContaining({
        source_kind: "qbittorrent",
        path_remaps: [{ from_prefix: "/data", to_prefix: "/nas" }],
        trust_fastresume_bitfield: true,
        lazy_verify_before_upload: true,
      }),
    );

    const row0 = screen.getByTestId("migration-preview-row-0");
    expect(row0).not.toHaveTextContent("\u202E");
    expect(row0).toHaveTextContent("[U+202E:RLO]");
    expect(screen.getByTestId("migration-preview-badges")).toHaveTextContent("Private (BEP 27): 1");

    // Going Back preserves user-entered remap rules and client selection.
    await user.click(screen.getByTestId("migration-back-btn"));
    expect(screen.getByTestId("migration-remap-from-0")).toHaveValue("/data");
    expect(screen.getByTestId("migration-remap-to-0")).toHaveValue("/nas");

    await user.click(screen.getByTestId("migration-preview-submit-btn"));
    await waitFor(() => {
      expect(screen.getByTestId("migration-execute-btn")).toBeInTheDocument();
    });

    await user.click(screen.getByTestId("migration-execute-btn"));
    await waitFor(() => {
      expect(screen.getByTestId("migration-report-panel")).toBeInTheDocument();
    });
    expect(transport.executeMigrationSpy).toHaveBeenCalledWith(
      "C:\\Users\\Alice\\AppData\\Local\\qBittorrent",
      expect.objectContaining({ source_kind: "qbittorrent" }),
      true,
    );
    expect(screen.getByTestId("migration-report-panel")).toHaveTextContent(
      "Lazy-verify pieces protected: 64",
    );

    await user.click(screen.getByTestId("migration-done-btn"));
    await waitFor(() => {
      expect(screen.queryByTestId("migration-wizard-dialog")).not.toBeInTheDocument();
    });
  });

  it("exposes Migration Wizard in Command Palette only for DesktopUi/Admin with IPC migration support", async () => {
    const user = userEvent.setup();
    const ipcTransport = new MockControlTransport({
      scope: "Admin",
      authenticated: true,
      enableDesktopMigration: true,
    });
    render(<App transport={ipcTransport} initialWizardOpen={false} />);

    await user.click(screen.getByTestId("open-command-palette-btn"));
    expect(screen.getByTestId("command-option-client-migration")).toBeInTheDocument();
    await user.click(screen.getByTestId("command-option-client-migration"));
    await waitFor(() => {
      expect(screen.getByTestId("migration-wizard-dialog")).toBeInTheDocument();
    });

    // StandardRemote and remote PWA (without desktop bridge migration methods) must show CLI hint.
    const remoteTransport = new MockControlTransport({
      scope: "StandardRemote",
      authenticated: true,
      enableDesktopMigration: false,
    });
    render(<App transport={remoteTransport} initialWizardOpen={false} initialView="settings" />);
    const dlTabs = screen.getAllByRole("tab", { name: "Downloads & Save Roots" });
    await user.click(dlTabs[dlTabs.length - 1]!);
    expect(screen.getByTestId("migration-cli-hint")).toBeInTheDocument();
    expect(screen.queryByTestId("open-migration-wizard-btn")).not.toBeInTheDocument();
  });
});
