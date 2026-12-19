import React from "react";
import { act, fireEvent, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";
import App from "../App";
import { CreateTorrentModal } from "../components/CreateTorrentModal";
import { LifecycleSettingsSection } from "../components/LifecycleSettingsSection";
import { MigrationWizard } from "../components/MigrationWizard";
import { OrphanSweeperModal } from "../components/OrphanSweeperModal";
import { SettingsView } from "../components/SettingsView";
import { TrackerManagerModal } from "../components/TrackerManagerModal";
import { UpdatesSettingsSection } from "../components/UpdatesSettingsSection";
import { getRbacCapabilities } from "../security/rbac";
import { createSettingsStoreState } from "../state/settingsStore";
import type { ControlTransport } from "../transport/ControlTransport";
import { advanceDeltaResume, createDeltaResumeState, deltaResumeRid } from "../transport/deltaResume";
import type {
  CreateTorrentResponse,
  DeltaSyncPacket,
  OrphanScanReport,
  TrackerBatchEditReport,
  TrackerDomainPolicy,
  UpdateStatusSnapshot,
} from "../types/api";
import { DEFAULT_APP_SETTINGS } from "../types/settings";
import { MockControlTransport } from "./mockTransport";

describe("W4-E Secondary UI Polish (L28, L29, L30)", () => {
  it("L28: TrackerManagerModal syncs initialDomainFilter on open/prop change and resets policy editor fields when switching to domain without policy", async () => {
    const user = userEvent.setup();
    const policyAlpha: TrackerDomainPolicy = {
      domain: "alpha.example",
      share_limit: { max_ratio: 2.5, max_seeding_time_ms: 120 * 60_000, mode: "match_all", action: "remove" },
      download_limit_bps: 1024 * 1024,
      upload_limit_bps: 512 * 1024,
    };
    const transport = new MockControlTransport({ scope: "Admin" });
    transport.getTrackerSummary = vi.fn(async () => ({
      domains: [
        {
          domain: "alpha.example",
          torrent_count: 2,
          working_count: 2,
          unregistered_count: 0,
          error_count: 0,
          policy: policyAlpha,
        },
        {
          domain: "beta.example",
          torrent_count: 1,
          working_count: 1,
          unregistered_count: 0,
          error_count: 0,
          policy: null,
        },
      ],
    }));
    transport.getTrackerPolicies = vi.fn(async () => ({
      policies: [policyAlpha],
      applied_torrents: 2,
    }));

    const { rerender } = render(
      <TrackerManagerModal
        open={false}
        transport={transport}
        capabilities={getRbacCapabilities("Admin")}
        initialDomainFilter="alpha.example"
        onClose={vi.fn()}
      />,
    );

    rerender(
      <TrackerManagerModal
        open={true}
        transport={transport}
        capabilities={getRbacCapabilities("Admin")}
        initialDomainFilter="alpha.example"
        onClose={vi.fn()}
      />,
    );

    await waitFor(() => {
      expect(screen.getByTestId("tracker-domain-row-alpha.example")).toBeInTheDocument();
    });

    await user.click(screen.getByTestId("tracker-tab-policies"));
    expect((screen.getByTestId("policy-domain-input") as HTMLInputElement).value).toBe("alpha.example");
    expect((screen.getByTestId("policy-ratio-input") as HTMLInputElement).value).toBe("2.5");
    expect((screen.getByTestId("policy-ul-kib-input") as HTMLInputElement).value).toBe("512");

    // Switching initialDomainFilter prop to a domain without policy resets editor fields cleanly.
    rerender(
      <TrackerManagerModal
        open={true}
        transport={transport}
        capabilities={getRbacCapabilities("Admin")}
        initialDomainFilter="beta.example"
        onClose={vi.fn()}
      />,
    );

    await waitFor(() => {
      expect((screen.getByTestId("policy-domain-input") as HTMLInputElement).value).toBe("beta.example");
    });
    expect((screen.getByTestId("policy-ratio-input") as HTMLInputElement).value).toBe("");
    expect((screen.getByTestId("policy-ul-kib-input") as HTMLInputElement).value).toBe("");

    await user.click(screen.getByTestId("tracker-tab-batch"));
    expect((screen.getByTestId("batch-from-domain-input") as HTMLInputElement).value).toBe("beta.example");

    // Clicking Policy on alpha.example then Policy on beta.example resets fields when beta has policy=null.
    await user.click(screen.getByTestId("tracker-tab-summary"));
    const policyButtons = screen.getAllByRole("button", { name: "Policy" });
    await user.click(policyButtons[0]!);
    expect((screen.getByTestId("policy-ratio-input") as HTMLInputElement).value).toBe("2.5");

    await user.click(screen.getByTestId("tracker-tab-summary"));
    const policyButtons2 = screen.getAllByRole("button", { name: "Policy" });
    await user.click(policyButtons2[1]!);
    expect((screen.getByTestId("policy-domain-input") as HTMLInputElement).value).toBe("beta.example");
    expect((screen.getByTestId("policy-ratio-input") as HTMLInputElement).value).toBe("");
    expect((screen.getByTestId("policy-ul-kib-input") as HTMLInputElement).value).toBe("");
  });

  it("L29: SettingsView surfaces speed preset errors and requires confirmation before Stop Background Service", async () => {
    const user = userEvent.setup();
    const transport = new MockControlTransport({ scope: "Admin", authenticated: true });
    const onSaveSchedule = vi.fn().mockRejectedValue(new Error("schedule update failed"));
    const onShutdownDaemon = vi.fn().mockResolvedValue(undefined);
    const onNotify = vi.fn();

    render(
      <SettingsView
        store={createSettingsStoreState(DEFAULT_APP_SETTINGS)}
        transport={transport}
        capabilities={getRbacCapabilities("Admin")}
        onRefreshInterfaces={vi.fn()}
        onUpdateField={vi.fn()}
        onCancel={vi.fn()}
        onApply={vi.fn()}
        onOpenPhonePairing={vi.fn()}
        onOpenLeakSelfTest={vi.fn()}
        onSaveSchedule={onSaveSchedule}
        onShutdownDaemon={onShutdownDaemon}
        onNotify={onNotify}
        applying={false}
        statusMessage={null}
        errorMessages={[]}
      />,
    );

    await user.click(screen.getByRole("tab", { name: "Speed & Queue" }));
    await user.click(screen.getByTestId("speed-preset-balanced"));
    await waitFor(() => {
      expect(screen.getByTestId("schedule-error-banner")).toHaveTextContent("schedule update failed");
    });
    expect(screen.getByTestId("speed-preset-balanced")).not.toBeDisabled();

    // Stop Background Service requires explicit inline confirmation.
    await user.click(screen.getByRole("tab", { name: "Remote Access & Pairing" }));
    await user.click(screen.getByTestId("shutdown-daemon-btn"));
    expect(onShutdownDaemon).not.toHaveBeenCalled();
    expect(screen.getByTestId("shutdown-confirm-box")).toBeInTheDocument();

    // Canceling dismisses without calling onShutdownDaemon.
    await user.click(screen.getByTestId("cancel-shutdown-daemon-btn"));
    expect(onShutdownDaemon).not.toHaveBeenCalled();
    expect(screen.queryByTestId("shutdown-confirm-box")).not.toBeInTheDocument();

    // Confirming invokes onShutdownDaemon once.
    await user.click(screen.getByTestId("shutdown-daemon-btn"));
    await user.click(screen.getByTestId("confirm-shutdown-daemon-btn"));
    await waitFor(() => {
      expect(onShutdownDaemon).toHaveBeenCalledTimes(1);
    });
  });

  it("L30: LifecycleSettingsSection clears errors cleanly under React StrictMode without impure state updaters", async () => {
    const user = userEvent.setup();
    const transport = new MockControlTransport({ scope: "Admin" });

    render(
      <React.StrictMode>
        <LifecycleSettingsSection
          transport={transport}
          capabilities={getRbacCapabilities("Admin")}
          onNotify={vi.fn()}
        />
      </React.StrictMode>,
    );

    await waitFor(() => {
      expect(transport.getLifecycleStatusSpy).toHaveBeenCalled();
    });

    const minInput = screen.getByTestId("lifecycle-min-free-input");
    const resumeInput = screen.getByTestId("lifecycle-resume-free-input");

    await user.type(minInput, "abc");
    fireEvent.blur(minInput);
    expect(screen.getByTestId("lifecycle-min-free-error")).toBeInTheDocument();

    await user.clear(minInput);
    await user.type(minInput, "5");
    expect(screen.queryByTestId("lifecycle-min-free-error")).not.toBeInTheDocument();

    await user.type(resumeInput, "2");
    fireEvent.blur(resumeInput);
    expect(screen.getByTestId("lifecycle-resume-free-error")).toBeInTheDocument();

    await user.clear(resumeInput);
    await user.type(resumeInput, "8");
    expect(screen.queryByTestId("lifecycle-resume-free-error")).not.toBeInTheDocument();
  });

  it("L30: UpdatesSettingsSection ignores stale checkForUpdates response after transport session change", async () => {
    const user = userEvent.setup();
    let resolveStaleCheck!: (snap: UpdateStatusSnapshot) => void;
    const t1 = new MockControlTransport({ scope: "Admin" });
    const baseSnap = await t1.getUpdateStatus();
    t1.checkForUpdates = vi.fn(
      () =>
        new Promise<UpdateStatusSnapshot>((res) => {
          resolveStaleCheck = res;
        }),
    );

    const t2 = new MockControlTransport({
      scope: "Admin",
      updateSnapshot: { ...baseSnap, current_version: "0.9.9" },
    });

    const { rerender } = render(
      <UpdatesSettingsSection
        transport={t1}
        capabilities={getRbacCapabilities("Admin")}
      />,
    );

    await waitFor(() => {
      expect(screen.getByTestId("updates-current-version")).toHaveTextContent("0.4.1");
    });

    await user.click(screen.getByTestId("updates-check-now-btn"));
    expect(t1.checkForUpdates).toHaveBeenCalledTimes(1);

    // Switch transport while checkForUpdates is in flight.
    rerender(
      <UpdatesSettingsSection
        transport={t2}
        capabilities={getRbacCapabilities("Admin")}
      />,
    );

    await waitFor(() => {
      expect(screen.getByTestId("updates-current-version")).toHaveTextContent("0.9.9");
    });

    await act(async () => {
      resolveStaleCheck({ ...baseSnap, current_version: "0.0.1-stale" });
      await Promise.resolve();
    });

    expect(screen.getByTestId("updates-current-version")).toHaveTextContent("0.9.9");
    expect(screen.queryByText(/0\.0\.1-stale/)).not.toBeInTheDocument();
  });

  it("L30: OrphanSweeperModal ignores stale scanOrphans result after modal closes and reopens", async () => {
    const user = userEvent.setup();
    let resolveScan!: (rep: OrphanScanReport) => void;
    const transport = new MockControlTransport({ scope: "Admin" });
    transport.scanOrphans = vi.fn(
      () =>
        new Promise<OrphanScanReport>((res) => {
          resolveScan = res;
        }),
    );

    const { rerender } = render(
      <OrphanSweeperModal
        open={true}
        transport={transport}
        capabilities={getRbacCapabilities("Admin")}
        onClose={vi.fn()}
      />,
    );

    await user.click(screen.getByTestId("orphan-scan-btn"));
    expect(transport.scanOrphans).toHaveBeenCalledTimes(1);

    // Close and reopen while scan is still pending.
    rerender(
      <OrphanSweeperModal
        open={false}
        transport={transport}
        capabilities={getRbacCapabilities("Admin")}
        onClose={vi.fn()}
      />,
    );
    rerender(
      <OrphanSweeperModal
        open={true}
        transport={transport}
        capabilities={getRbacCapabilities("Admin")}
        onClose={vi.fn()}
      />,
    );

    await act(async () => {
      resolveScan({
        entries: [
          {
            path: "/downloads/stale.bin",
            rel_path: "stale.bin",
            root: "/downloads",
            size_bytes: 512,
            modified_secs: 100,
          },
        ],
        total_bytes: 512,
        scanned_entries: 1,
        skipped_symlinks: 0,
        refused_symlinks: [],
        truncated: false,
        confirmation_token: "a".repeat(64),
      });
      await Promise.resolve();
    });

    expect(screen.queryByTestId("orphan-scan-results")).not.toBeInTheDocument();
    expect(screen.getByTestId("orphan-scan-btn")).not.toBeDisabled();
  });

  it("L30: CreateTorrentModal defers URL.revokeObjectURL, shows skipped_symlinks when excluded_count=0, and resets on reopen", async () => {
    const sampleResp: CreateTorrentResponse = {
      torrent_base64: btoa("d4:infod4:name4:testee"),
      name: "symlink-release",
      format: "v1",
      info_hash_v1: "a".repeat(40),
      is_single_file: false,
      is_private: false,
      total_size: 1024,
      piece_length: 16384,
      piece_count: 1,
      file_count: 1,
      excluded_count: 0,
      excluded_sample: [],
      skipped_symlinks: 3,
      magnet_uri: null,
      warnings: [],
      seeded_torrent_id: null,
      rid: 2,
    };
    const transport: ControlTransport = Object.assign(
      new MockControlTransport({ scope: "Admin" }),
      { createTorrent: vi.fn().mockResolvedValue(sampleResp) },
    );

    const { rerender } = render(
      <CreateTorrentModal
        open={true}
        transport={transport}
        capabilities={getRbacCapabilities("Admin")}
        approvedSaveRoots={["/downloads"]}
        onClose={vi.fn()}
      />,
    );

    fireEvent.change(screen.getByTestId("create-source-path-input"), {
      target: { value: "/downloads/symlink-release" },
    });
    fireEvent.click(screen.getByTestId("submit-create-torrent-btn"));

    await waitFor(() => {
      expect(screen.getByTestId("create-result-card")).toBeInTheDocument();
    });
    expect(screen.getByTestId("create-excluded-summary")).toHaveTextContent("Skipped 3 symlink(s)");

    // Verify URL.revokeObjectURL is deferred via setTimeout(..., 1000).
    vi.useFakeTimers();
    const createUrlSpy = vi.spyOn(URL, "createObjectURL").mockReturnValue("blob:test-torrent");
    const revokeUrlSpy = vi.spyOn(URL, "revokeObjectURL").mockImplementation(() => {});
    const clickSpy = vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(() => {});
    try {
      fireEvent.click(screen.getByTestId("create-download-torrent-btn"));
      expect(clickSpy).toHaveBeenCalledTimes(1);
      expect(revokeUrlSpy).not.toHaveBeenCalled();

      act(() => {
        vi.advanceTimersByTime(1_000);
      });
      expect(revokeUrlSpy).toHaveBeenCalledWith("blob:test-torrent");
    } finally {
      clickSpy.mockRestore();
      createUrlSpy.mockRestore();
      revokeUrlSpy.mockRestore();
      vi.useRealTimers();
    }

    // Close and reopen -> form inputs and previous result/skipped symlinks reset cleanly.
    rerender(
      <CreateTorrentModal
        open={false}
        transport={transport}
        capabilities={getRbacCapabilities("Admin")}
        approvedSaveRoots={["/downloads"]}
        onClose={vi.fn()}
      />,
    );
    rerender(
      <CreateTorrentModal
        open={true}
        transport={transport}
        capabilities={getRbacCapabilities("Admin")}
        approvedSaveRoots={["/downloads"]}
        onClose={vi.fn()}
      />,
    );

    expect((screen.getByTestId("create-source-path-input") as HTMLInputElement).value).toBe("");
    expect(screen.queryByTestId("create-result-card")).not.toBeInTheDocument();
  });

  it("L30: MigrationWizard keeps Step 3 error banner visible when onCompleted throws", async () => {
    const user = userEvent.setup();
    const transport = new MockControlTransport({
      scope: "DesktopUi",
      enableDesktopMigration: true,
      pickImportSourceResult: "/tmp/qb",
      migrationPreviewResult: {
        detected_kind: "qbittorrent",
        source_dir: "/tmp/qb",
        total_found: 1,
        ready_count: 1,
        missing_path_count: 0,
        already_exists_count: 0,
        error_count: 0,
        private_count: 0,
        unique_save_roots: ["/downloads"],
        categories: [],
        items: [
          {
            index: 0,
            source_kind: "qbittorrent",
            info_hash_hex: "11".repeat(20),
            name: "Item.iso",
            is_private: false,
            total_size: 1024,
            piece_count: 1,
            have_pieces: 1,
            original_save_path: "/downloads",
            remapped_save_path: "/downloads",
            save_path_exists: true,
            payload_present: true,
            paused: false,
            sequential: false,
            category: null,
            tags: [],
            uploaded_bytes: 0,
            downloaded_bytes: 1024,
            file_remap_count: 0,
            action: "import_ready",
            warnings: [],
            error: null,
          },
        ],
        truncated: false,
      },
      migrationExecuteResult: {
        detected_kind: "qbittorrent",
        total_scanned: 1,
        imported_count: 1,
        paused_missing_count: 0,
        skipped_duplicates: 0,
        skipped_errors: 0,
        categories_merged: 0,
        approved_roots_added: 0,
        total_lazy_verify_pieces: 1,
        warnings: [],
        errors: [],
      },
    });

    const onCompleted = vi.fn().mockRejectedValue(new Error("post-import refresh failed"));

    render(
      <MigrationWizard
        open={true}
        transport={transport}
        onCompleted={onCompleted}
        onClose={vi.fn()}
      />,
    );

    await user.click(screen.getByTestId("migration-pick-source-btn"));
    await user.click(screen.getByTestId("migration-preview-submit-btn"));
    await waitFor(() => {
      expect(screen.getByTestId("migration-execute-btn")).toBeInTheDocument();
    });

    await user.click(screen.getByTestId("migration-execute-btn"));
    await waitFor(() => {
      expect(screen.getByTestId("migration-report-panel")).toBeInTheDocument();
      expect(screen.getByTestId("migration-error-banner")).toHaveTextContent(
        "post-import refresh failed",
      );
    });
  });

  it("L30: deltaResume rejects negative chunk_index values", () => {
    const initial = createDeltaResumeState(5);
    const makePkt = (chunk_index: number, chunk_total: number): DeltaSyncPacket => ({
      rid: 9,
      full_update: false,
      removed: [],
      torrents: [],
      patches: [],
      chunk_index,
      chunk_total,
      server_stats: {
        rid: 9,
        total_torrents: 0,
        active_torrents: 0,
        paused_torrents: 0,
        seeding_torrents: 0,
        connected_peers: 0,
        total_uploaded: 0,
        total_downloaded: 0,
      },
    });

    const negMulti = advanceDeltaResume(initial, makePkt(-1, 3));
    expect(negMulti.accept).toBe(false);
    expect(negMulti.state.series).toBeNull();
    expect(deltaResumeRid(negMulti.state)).toBe(0);

    const negSingle = advanceDeltaResume(initial, makePkt(-2, 1));
    expect(negSingle.accept).toBe(false);
    expect(deltaResumeRid(negSingle.state)).toBe(0);
  });

  it("Gate repair: App + SettingsView surfaces schedule-error-banner when updateAutomationSchedule fails, and TrackerManagerModal drops stale async results", async () => {
    const user = userEvent.setup();
    const transport = new MockControlTransport({ scope: "Admin", authenticated: true });
    transport.updateAutomationSchedule = vi
      .fn()
      .mockRejectedValue(new Error("daemon rejected schedule"));

    const { unmount } = render(
      <App transport={transport} initialWizardOpen={false} initialView="settings" />,
    );
    await user.click(screen.getByRole("tab", { name: "Speed & Queue" }));
    await user.click(screen.getByTestId("speed-preset-balanced"));
    await waitFor(() => {
      expect(screen.getByTestId("schedule-error-banner")).toHaveTextContent(
        "daemon rejected schedule",
      );
    });
    unmount();

    // TrackerManagerModal ignores stale batchEditTrackers result after close+reopen.
    let resolveBatch!: (rep: TrackerBatchEditReport) => void;
    const tmTransport = new MockControlTransport({ scope: "Admin" });
    tmTransport.getTrackerSummary = vi.fn().mockResolvedValue({ domains: [] });
    tmTransport.getTrackerPolicies = vi.fn().mockResolvedValue({ policies: [], applied_torrents: 0 });
    tmTransport.batchEditTrackers = vi.fn(
      () =>
        new Promise<TrackerBatchEditReport>((res) => {
          resolveBatch = res;
        }),
    );

    const { rerender } = render(
      <TrackerManagerModal
        open={true}
        transport={tmTransport}
        capabilities={getRbacCapabilities("Admin")}
        onClose={vi.fn()}
      />,
    );

    await user.click(screen.getByTestId("tracker-tab-batch"));
    await user.type(screen.getByTestId("batch-from-domain-input"), "old.example");
    await user.type(screen.getByTestId("batch-to-domain-input"), "new.example");
    await user.click(screen.getByTestId("batch-preview-btn"));

    rerender(
      <TrackerManagerModal
        open={false}
        transport={tmTransport}
        capabilities={getRbacCapabilities("Admin")}
        onClose={vi.fn()}
      />,
    );
    rerender(
      <TrackerManagerModal
        open={true}
        transport={tmTransport}
        capabilities={getRbacCapabilities("Admin")}
        onClose={vi.fn()}
      />,
    );

    await act(async () => {
      resolveBatch({
        dry_run: true,
        matched_torrents: 1,
        updated_torrents: 1,
        unchanged_torrents: 0,
        skipped_errors: 0,
        changes: [
          {
            torrent_id: 99,
            name: "Stale.iso",
            masked_before: [["old.example/announce"]],
            masked_after: [["new.example/announce"]],
            changed: true,
          },
        ],
      });
      await Promise.resolve();
    });

    expect(screen.queryByTestId("batch-preview-report")).not.toBeInTheDocument();
  });
});
