import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";
import App from "../App";
import { LifecycleSettingsSection } from "../components/LifecycleSettingsSection";
import { OrphanSweeperModal } from "../components/OrphanSweeperModal";
import { getRbacCapabilities } from "../security/rbac";
import { ApiTransportError, type BtDesktopBridge } from "../transport/ControlTransport";
import { DesktopBridgeControlTransport } from "../transport/DesktopBridgeTransport";
import { HttpControlTransport } from "../transport/HttpControlTransport";
import type { OrphanScanReport, RbacScope } from "../types/api";
import { DEFAULT_APP_SETTINGS } from "../types/settings";
import { MockControlTransport } from "./mockTransport";

const GIB = 1024 * 1024 * 1024;
const RLO = "\u202E";

describe("Lifecycle Rules & Confined Orphan Sweeper UI", () => {
  it("enforces strict RBAC gating across ArrAutomation, ReadOnly, StandardRemote, StreamOnly, DesktopUi, and Admin", async () => {
    for (const deniedScope of [
      "ArrAutomation",
      "ReadOnly",
      "StreamOnly",
      "StandardRemote",
    ] as RbacScope[]) {
      expect(getRbacCapabilities(deniedScope).canManageLifecycle).toBe(false);

      const deniedTransport = new MockControlTransport({ scope: deniedScope });
      const { unmount } = render(
        <LifecycleSettingsSection
          transport={deniedTransport}
          capabilities={getRbacCapabilities(deniedScope)}
          onOpenOrphanSweeper={vi.fn()}
        />,
      );
      expect(screen.getByTestId("lifecycle-rbac-denied")).toBeInTheDocument();
      expect(screen.queryByTestId("lifecycle-settings-form")).toBeNull();
      expect(screen.queryByTestId("open-orphan-sweeper-btn")).toBeNull();
      expect(deniedTransport.getLifecycleStatusSpy).not.toHaveBeenCalled();
      unmount();

      const { unmount: unmountModal } = render(
        <OrphanSweeperModal
          open={true}
          transport={deniedTransport}
          capabilities={getRbacCapabilities(deniedScope)}
          onClose={vi.fn()}
        />,
      );
      expect(screen.getByTestId("orphan-rbac-denied")).toBeInTheDocument();
      expect(screen.queryByTestId("orphan-scan-form")).toBeNull();
      expect(deniedTransport.scanOrphansSpy).not.toHaveBeenCalled();
      unmountModal();
    }

    // StandardRemote also hides the Orphan Sweeper tool button and command palette action in App.
    const stdTransport = new MockControlTransport({ scope: "StandardRemote" });
    const { unmount: unmountAppStd } = render(
      <App
        transport={stdTransport}
        initialSettings={DEFAULT_APP_SETTINGS}
        initialWizardOpen={false}
        initialView="settings"
      />,
    );
    expect(screen.queryByTestId("settings-tool-orphan-sweeper-btn")).toBeNull();
    fireEvent.click(screen.getByTestId("open-command-palette-btn"));
    expect(screen.queryByTestId("command-option-orphan-sweeper")).toBeNull();
    unmountAppStd();

    for (const allowedScope of ["DesktopUi", "Admin"] as RbacScope[]) {
      expect(getRbacCapabilities(allowedScope).canManageLifecycle).toBe(true);
      const allowedTransport = new MockControlTransport({
        scope: allowedScope,
        lifecycleSnapshot: {
          config: {
            enabled: true,
            min_free_bytes: 2 * GIB,
            resume_free_bytes: 4 * GIB,
            unregistered_tag: "unreg-hold",
            unregistered_grace_secs: 600,
          },
          paused_for_low_space: [
            {
              torrent_id: 7,
              save_path: `/downloads/movie${RLO}fdp.exe`,
              paused_at_ms: 1000,
              observed_available_bytes: 512 * 1024 * 1024,
              min_free_bytes: 2 * GIB,
              reason: "low_disk_space",
            },
          ],
          tagged_unregistered: { "9": "unreg-hold" },
        },
      });
      const { unmount } = render(
        <LifecycleSettingsSection
          transport={allowedTransport}
          capabilities={getRbacCapabilities(allowedScope)}
          onOpenOrphanSweeper={vi.fn()}
        />,
      );
      await waitFor(() => {
        expect(allowedTransport.getLifecycleStatusSpy).toHaveBeenCalledTimes(1);
      });
      expect(screen.getByTestId("lifecycle-low-space-count")).toHaveTextContent(
        "Low-space paused: 1",
      );
      expect(screen.getByTestId("lifecycle-unregistered-count")).toHaveTextContent(
        "Unregistered tagged: 1",
      );
      expect(screen.getByTestId("lifecycle-low-space-list")).toHaveTextContent("[U+202E:RLO]");
      expect(screen.getByTestId("open-orphan-sweeper-btn")).toBeInTheDocument();
      unmount();
    }
  });

  it("validates hysteresis (resume < min), focuses invalid field, and supports transactional Discard/Apply", async () => {
    const user = userEvent.setup();
    const transport = new MockControlTransport({
      scope: "Admin",
      lifecycleSnapshot: {
        config: {
          enabled: false,
          min_free_bytes: 2 * GIB,
          resume_free_bytes: 5 * GIB,
          unregistered_tag: "unreg",
          unregistered_grace_secs: 300,
        },
        paused_for_low_space: [],
        tagged_unregistered: {},
      },
    });

    render(
      <LifecycleSettingsSection
        transport={transport}
        capabilities={getRbacCapabilities("Admin")}
        onNotify={vi.fn()}
      />,
    );

    await waitFor(() => {
      expect(screen.getByTestId("lifecycle-min-free-input")).toHaveValue("2");
    });

    const minInput = screen.getByTestId("lifecycle-min-free-input") as HTMLInputElement;
    const resumeInput = screen.getByTestId("lifecycle-resume-free-input") as HTMLInputElement;
    const tagInput = screen.getByTestId("lifecycle-unregistered-tag-input") as HTMLInputElement;
    const graceInput = screen.getByTestId("lifecycle-grace-secs-input") as HTMLInputElement;

    // Draft edit + Discard emits zero mutations.
    await user.clear(minInput);
    await user.type(minInput, "10");
    await user.click(screen.getByTestId("lifecycle-cancel-btn"));
    expect(minInput.value).toBe("2");
    expect(transport.updateLifecycleConfigSpy).not.toHaveBeenCalled();

    // Hysteresis violation: resume < min sets aria-invalid="true" and focuses resumeInput.
    await user.clear(minInput);
    await user.type(minInput, "8");
    await user.clear(resumeInput);
    await user.type(resumeInput, "4");
    await user.click(screen.getByTestId("lifecycle-apply-btn"));

    expect(transport.updateLifecycleConfigSpy).not.toHaveBeenCalled();
    expect(resumeInput).toHaveAttribute("aria-invalid", "true");
    expect(screen.getByTestId("lifecycle-resume-free-error")).toHaveTextContent(
      /greater than or equal to minimum/i,
    );
    expect(resumeInput.getAttribute("aria-describedby")).toContain(
      screen.getByTestId("lifecycle-resume-free-error").id,
    );
    expect(document.activeElement).toBe(resumeInput);

    // Invalid unregistered tag focuses tagInput.
    await user.clear(resumeInput);
    await user.type(resumeInput, "12");
    await user.clear(tagInput);
    await user.type(tagInput, "bad,tag");
    await user.click(screen.getByTestId("lifecycle-apply-btn"));
    expect(tagInput).toHaveAttribute("aria-invalid", "true");
    expect(document.activeElement).toBe(tagInput);
    expect(transport.updateLifecycleConfigSpy).not.toHaveBeenCalled();

    // Fix tag, enable lifecycle, adjust grace window, and apply cleanly.
    await user.clear(tagInput);
    await user.type(tagInput, "stale-tracker");
    await user.clear(graceInput);
    await user.type(graceInput, "120");
    await user.click(screen.getByTestId("lifecycle-enabled-checkbox"));
    await user.click(screen.getByTestId("lifecycle-apply-btn"));

    await waitFor(() => {
      expect(transport.updateLifecycleConfigSpy).toHaveBeenCalledWith({
        enabled: true,
        min_free_bytes: 8 * GIB,
        resume_free_bytes: 12 * GIB,
        unregistered_tag: "stale-tracker",
        unregistered_grace_secs: 120,
      });
    });
    expect(screen.getByTestId("lifecycle-status-msg")).toHaveTextContent(/applied/i);
  });

  it("escapes BiDi paths in orphan scan, defaults to quarantine, requires confirmation, and supports delete", async () => {
    const user = userEvent.setup();
    const bidiRel = `folder/invoice${RLO}fdp.exe`;
    const bidiPath = `/downloads/${bidiRel}`;
    const bidiRoot = `/downloads${RLO}root`;
    const bidiRefused = `/downloads/escape${RLO}link`;

    const scanReport: OrphanScanReport = {
      entries: [
        {
          path: bidiPath,
          rel_path: bidiRel,
          root: bidiRoot,
          size_bytes: 4096,
          modified_secs: 1_700_000_000,
        },
      ],
      total_bytes: 4096,
      scanned_entries: 42,
      skipped_symlinks: 2,
      refused_symlinks: [bidiRefused],
      truncated: true,
      confirmation_token: "11223344556677889900aabbccddeeff".repeat(2),
    };

    const transport = new MockControlTransport({
      scope: "DesktopUi",
      orphanScanReport: scanReport,
      orphanSweepReport: {
        mode: "move_to_quarantine",
        swept_count: 1,
        reclaimed_bytes: 4096,
        quarantined_paths: [`/downloads/.diskrete-quarantine/112233445566/${bidiRel}`],
        failed: [],
      },
    });

    render(
      <OrphanSweeperModal
        open={true}
        transport={transport}
        capabilities={getRbacCapabilities("DesktopUi")}
        onNotify={vi.fn()}
        onClose={vi.fn()}
      />,
    );

    await user.click(screen.getByTestId("orphan-scan-btn"));
    await waitFor(() => {
      expect(screen.getByTestId("orphan-scan-results")).toBeInTheDocument();
    });

    expect(screen.getByTestId("orphan-entry-count")).toHaveTextContent("1 orphan file");
    expect(screen.getByTestId("orphan-total-bytes")).toHaveTextContent("4.00 KB");
    expect(screen.getByTestId("orphan-skipped-symlinks-badge")).toHaveTextContent("Skipped 2 symlinks");
    expect(screen.getByTestId("orphan-truncated-badge")).toHaveTextContent("Truncated");
    expect(screen.getByTestId("orphan-confirmation-token")).toHaveTextContent("Token 112233445566");

    const entriesListText = screen.getByTestId("orphan-entries-list").textContent ?? "";
    const refusedText = screen.getByTestId("orphan-refused-symlinks").textContent ?? "";
    expect(entriesListText).toContain("[U+202E:RLO]");
    expect(refusedText).toContain("[U+202E:RLO]");
    expect(entriesListText).not.toContain(RLO);
    expect(refusedText).not.toContain(RLO);

    // Default mode is move_to_quarantine.
    const quarantineRadio = screen.getByTestId("orphan-mode-quarantine") as HTMLInputElement;
    const deleteRadio = screen.getByTestId("orphan-mode-delete") as HTMLInputElement;
    expect(quarantineRadio.checked).toBe(true);
    expect(deleteRadio.checked).toBe(false);

    // Submit without confirmation checks -> blocks, sets aria-invalid, focuses checkbox.
    const confirmBox = screen.getByTestId("orphan-confirm-checkbox") as HTMLInputElement;
    await user.click(screen.getByTestId("orphan-sweep-submit-btn"));
    expect(transport.sweepOrphansSpy).not.toHaveBeenCalled();
    expect(confirmBox).toHaveAttribute("aria-invalid", "true");
    expect(document.activeElement).toBe(confirmBox);

    // Check confirmation and sweep with Move to Quarantine.
    await user.click(confirmBox);
    await user.click(screen.getByTestId("orphan-sweep-submit-btn"));
    await waitFor(() => {
      expect(transport.sweepOrphansSpy).toHaveBeenCalledWith({
        mode: "move_to_quarantine",
        confirmation_token: scanReport.confirmation_token,
      });
    });
    expect(screen.getByTestId("orphan-sweep-result")).toHaveTextContent("Quarantined 1 file");
    expect(screen.getByTestId("orphan-sweep-result")).toHaveTextContent("[U+202E:RLO]");

    // Scan again and verify secondary Delete Permanently path resets confirmation and warns.
    await user.click(screen.getByTestId("orphan-scan-btn"));
    await waitFor(() => {
      expect(screen.getByTestId("orphan-sweep-form")).toBeInTheDocument();
    });
    await user.click(screen.getByTestId("orphan-confirm-checkbox"));
    expect((screen.getByTestId("orphan-confirm-checkbox") as HTMLInputElement).checked).toBe(true);

    await user.click(screen.getByTestId("orphan-mode-delete"));
    expect((screen.getByTestId("orphan-confirm-checkbox") as HTMLInputElement).checked).toBe(false);
    expect(screen.getByTestId("orphan-delete-warning")).toBeInTheDocument();

    await user.click(screen.getByTestId("orphan-confirm-checkbox"));
    await user.click(screen.getByTestId("orphan-sweep-submit-btn"));
    await waitFor(() => {
      expect(transport.sweepOrphansSpy).toHaveBeenLastCalledWith({
        mode: "delete",
        confirmation_token: scanReport.confirmation_token,
      });
    });
    expect(screen.getByTestId("orphan-sweep-result")).toHaveTextContent("Deleted 1 file");
  });

  it("recovers cleanly from 409 confirmation_token_mismatch by prompting and executing a fresh scan", async () => {
    const user = userEvent.setup();
    const transport = new MockControlTransport({ scope: "Admin" });
    const firstToken = "a".repeat(64);
    const freshToken = "b".repeat(64);

    const scanMock = vi
      .fn()
      .mockResolvedValueOnce({
        entries: [
          {
            path: "/downloads/stale.bin",
            rel_path: "stale.bin",
            root: "/downloads",
            size_bytes: 1024,
            modified_secs: 100,
          },
        ],
        total_bytes: 1024,
        scanned_entries: 10,
        skipped_symlinks: 0,
        refused_symlinks: [],
        truncated: false,
        confirmation_token: firstToken,
      })
      .mockResolvedValueOnce({
        entries: [
          {
            path: "/downloads/stale.bin",
            rel_path: "stale.bin",
            root: "/downloads",
            size_bytes: 1024,
            modified_secs: 100,
          },
          {
            path: "/downloads/new_orphan.bin",
            rel_path: "new_orphan.bin",
            root: "/downloads",
            size_bytes: 2048,
            modified_secs: 200,
          },
        ],
        total_bytes: 3072,
        scanned_entries: 11,
        skipped_symlinks: 0,
        refused_symlinks: [],
        truncated: false,
        confirmation_token: freshToken,
      });

    const sweepMock = vi
      .fn()
      .mockRejectedValueOnce(
        new ApiTransportError(409, {
          code: "confirmation_token_mismatch",
          error: "orphan sweep confirmation token mismatch or stale scan",
        }),
      )
      .mockResolvedValueOnce({
        mode: "move_to_quarantine",
        swept_count: 2,
        reclaimed_bytes: 3072,
        quarantined_paths: [
          "/downloads/.diskrete-quarantine/bbbbbbbbbbbb/stale.bin",
          "/downloads/.diskrete-quarantine/bbbbbbbbbbbb/new_orphan.bin",
        ],
        failed: [],
      });

    transport.scanOrphans = scanMock;
    transport.sweepOrphans = sweepMock;

    render(
      <OrphanSweeperModal
        open={true}
        transport={transport}
        capabilities={getRbacCapabilities("Admin")}
        onClose={vi.fn()}
      />,
    );

    await user.click(screen.getByTestId("orphan-scan-btn"));
    await waitFor(() => {
      expect(screen.getByTestId("orphan-sweep-form")).toBeInTheDocument();
    });
    await user.click(screen.getByTestId("orphan-confirm-checkbox"));
    await user.click(screen.getByTestId("orphan-sweep-submit-btn"));

    await waitFor(() => {
      expect(screen.getByTestId("orphan-stale-token-alert")).toBeInTheDocument();
    });
    expect(screen.getByTestId("orphan-sweep-submit-btn")).toBeDisabled();
    expect(document.activeElement).toBe(screen.getByTestId("orphan-rescan-btn"));

    await user.click(screen.getByTestId("orphan-rescan-btn"));
    await waitFor(() => {
      expect(screen.getByTestId("orphan-entry-count")).toHaveTextContent("2 orphan files");
    });
    expect(screen.getByTestId("orphan-confirmation-token")).toHaveTextContent("Token bbbbbbbbbbbb");

    await user.click(screen.getByTestId("orphan-confirm-checkbox"));
    await user.click(screen.getByTestId("orphan-sweep-submit-btn"));
    await waitFor(() => {
      expect(sweepMock).toHaveBeenLastCalledWith({
        mode: "move_to_quarantine",
        confirmation_token: freshToken,
      });
    });
    expect(screen.getByTestId("orphan-sweep-result")).toHaveTextContent("Quarantined 2 files");
  });

  it("wires HttpControlTransport and DesktopBridgeControlTransport to lifecycle and orphan endpoints", async () => {
    const fetchMock = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({
            config: {
              enabled: true,
              min_free_bytes: 1024,
              resume_free_bytes: 2048,
              unregistered_tag: "unreg",
              unregistered_grace_secs: 300,
            },
            paused_for_low_space: [],
            tagged_unregistered: {},
          }),
          { status: 200 },
        ),
      )
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({
            code: "confirmation_token_mismatch",
            error: "orphan sweep confirmation token mismatch or stale scan",
          }),
          { status: 409 },
        ),
      );

    const http = new HttpControlTransport({
      baseUrl: "/app",
      initialScope: "Admin",
      initialAuthenticated: true,
      fetchFn: fetchMock,
    });

    const snap = await http.getLifecycleStatus();
    expect(snap.config.enabled).toBe(true);
    expect(fetchMock).toHaveBeenNthCalledWith(
      1,
      "/app/api/v1/automation/lifecycle",
      expect.objectContaining({ method: "GET" }),
    );

    await expect(
      http.sweepOrphans({ mode: "move_to_quarantine", confirmation_token: "stale" }),
    ).rejects.toMatchObject({
      status: 409,
      code: "confirmation_token_mismatch",
    });
    expect(fetchMock).toHaveBeenNthCalledWith(
      2,
      "/app/api/v1/automation/orphans/sweep",
      expect.objectContaining({ method: "POST" }),
    );

    const reqSpy = vi.fn().mockResolvedValue({
      status: 200,
      data: {
        entries: [],
        total_bytes: 0,
        scanned_entries: 0,
        skipped_symlinks: 0,
        refused_symlinks: [],
        truncated: false,
        confirmation_token: "0".repeat(64),
      },
    });
    const bridge: BtDesktopBridge = {
      request: reqSpy,
      subscribeDeltaSync: vi.fn().mockReturnValue(() => undefined),
    };
    const ipc = new DesktopBridgeControlTransport(bridge);
    await ipc.scanOrphans({ max_depth: 8 });
    expect(reqSpy).toHaveBeenCalledWith({
      method: "POST",
      path: "/api/v1/automation/orphans/scan",
      body: { max_depth: 8 },
    });
  });

  it("launches OrphanSweeperModal from SettingsView Automation tab and Command Palette", async () => {
    const user = userEvent.setup();
    const transport = new MockControlTransport({ scope: "DesktopUi" });

    render(
      <App
        transport={transport}
        initialSettings={DEFAULT_APP_SETTINGS}
        initialWizardOpen={false}
        initialView="settings"
      />,
    );

    await user.click(screen.getByRole("tab", { name: "Automation" }));
    await waitFor(() => {
      expect(screen.getByTestId("lifecycle-settings-section")).toBeInTheDocument();
    });
    await user.click(screen.getByTestId("open-orphan-sweeper-btn"));
    expect(screen.getByTestId("orphan-sweeper-modal")).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "Close Orphan Sweeper" }));
    await waitFor(() => {
      expect(screen.queryByTestId("orphan-sweeper-modal")).toBeNull();
    });

    await user.click(screen.getByTestId("open-command-palette-btn"));
    await user.click(screen.getByTestId("command-option-orphan-sweeper"));
    expect(screen.getByTestId("orphan-sweeper-modal")).toBeInTheDocument();
  });
});
