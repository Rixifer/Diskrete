import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";
import App from "../App";
import { UpdatesSettingsSection } from "../components/UpdatesSettingsSection";
import { getRbacCapabilities } from "../security/rbac";
import { type BtDesktopBridge } from "../transport/ControlTransport";
import { DesktopBridgeControlTransport } from "../transport/DesktopBridgeTransport";
import { HttpControlTransport } from "../transport/HttpControlTransport";
import type { RbacScope, UpdateStatusSnapshot } from "../types/api";
import { DEFAULT_APP_SETTINGS } from "../types/settings";
import { MockControlTransport } from "./mockTransport";

const HTTPS_PREFIX = ["https", "://"].join("");
const HTTP_PREFIX = ["http", "://"].join("");
const RLO = "\u202E";
const OFFICIAL_MANIFEST_URL = `${HTTPS_PREFIX}releases.example/diskrete/release-manifest.json`;
const CUSTOM_MANIFEST_URL = `${HTTPS_PREFIX}mirror.example/diskrete/release-manifest.json`;
const INSECURE_MANIFEST_URL = `${HTTP_PREFIX}mirror.example/diskrete/release-manifest.json`;

function makeCandidateSnapshot(overrides: Partial<UpdateStatusSnapshot> = {}): UpdateStatusSnapshot {
  return {
    current_version: "0.4.1",
    target_triple: "x86_64-pc-windows-msvc",
    install_method: "standalone",
    package_manager_hint: null,
    pinned_key_configured: true,
    config: {
      auto_check_enabled: false,
      check_interval_hours: 24,
      manifest_url: null,
    },
    effective_manifest_url: `${OFFICIAL_MANIFEST_URL}?src=${RLO}spoof`,
    compartment_mode: "vpn_interface",
    compartment_ready: true,
    min_seq: 3,
    last_checked_unix_secs: 1_700_000_000,
    last_error: null,
    candidate: {
      version: "0.5.0",
      tag: "v0.5.0",
      published_at: "2026-12-09T12:00:00Z",
      seq: 4,
      expires_at: null,
      is_newer_than_current: true,
      signature_verified: true,
      manifest_sha256: "a".repeat(64),
      recommended_artifact: {
        target: "x86_64-pc-windows-msvc",
        filename: `diskrete-0.5.0-${RLO}x86_64.msi`,
        sha256: "b".repeat(64),
        size_bytes: 24 * 1024 * 1024,
      },
      artifacts: [
        {
          target: "x86_64-pc-windows-msvc",
          filename: `diskrete-0.5.0-${RLO}x86_64.msi`,
          sha256: "b".repeat(64),
          size_bytes: 24 * 1024 * 1024,
        },
      ],
    },
    downloaded: null,
    ...overrides,
  };
}

describe("Verified Updater Settings UI", () => {
  it("renders environment summary, keeps auto-check OFF by default, and saves opt-in interval cleanly", async () => {
    const user = userEvent.setup();
    const transport = new MockControlTransport({ scope: "DesktopUi" });

    render(
      <UpdatesSettingsSection
        transport={transport}
        capabilities={getRbacCapabilities("DesktopUi")}
        onNotify={vi.fn()}
      />,
    );

    await waitFor(() => {
      expect(transport.getUpdateStatusSpy).toHaveBeenCalledTimes(1);
    });

    expect(screen.getByTestId("updates-current-version")).toHaveTextContent("0.4.1");
    expect(screen.getByTestId("updates-target-triple")).toHaveTextContent(
      "x86_64-pc-windows-msvc",
    );
    expect(screen.getByTestId("updates-install-method")).toHaveTextContent("Standalone");
    expect(screen.getByTestId("updates-pinned-key-status")).toHaveTextContent(
      "Pinned Ed25519 key configured",
    );
    expect(screen.getByTestId("updates-last-checked")).toHaveTextContent("Never");
    expect(screen.getByTestId("updates-compartment-note")).toHaveTextContent(
      "Active network compartment: vpn_interface (ready)",
    );

    const toggle = screen.getByTestId("updates-auto-check-toggle") as HTMLInputElement;
    const interval = screen.getByTestId("updates-interval-select") as HTMLSelectElement;
    expect(toggle.checked).toBe(false);
    expect(interval.value).toBe("24");
    expect(screen.queryByTestId("updates-manifest-url-input")).toBeNull();

    // Edit and Discard emits zero config mutations.
    await user.click(toggle);
    await user.selectOptions(interval, "72");
    expect(toggle.checked).toBe(true);
    await user.click(screen.getByTestId("updates-discard-btn"));
    expect(toggle.checked).toBe(false);
    expect(interval.value).toBe("24");
    expect(transport.updateUpdateConfigSpy).not.toHaveBeenCalled();

    // Opt in and save 72h interval.
    await user.click(toggle);
    await user.selectOptions(interval, "72");
    await user.click(screen.getByTestId("updates-save-btn"));

    await waitFor(() => {
      expect(transport.updateUpdateConfigSpy).toHaveBeenCalledWith({
        auto_check_enabled: true,
        check_interval_hours: 72,
      });
    });
    expect(screen.getByTestId("updates-status-msg")).toHaveTextContent(/saved/i);
  });

  it("shows up-to-date notice or verified candidate card, downloads installer, and invokes revealPath", async () => {
    const user = userEvent.setup();
    const upToDateSnap = makeCandidateSnapshot({
      candidate: {
        version: "0.4.1",
        tag: "v0.4.1",
        published_at: "2026-12-01T00:00:00Z",
        seq: 3,
        expires_at: null,
        is_newer_than_current: false,
        signature_verified: true,
        manifest_sha256: "c".repeat(64),
        recommended_artifact: null,
        artifacts: [],
      },
    });
    const upToDateTransport = new MockControlTransport({
      scope: "DesktopUi",
      checkUpdatesResult: upToDateSnap,
    });

    const { unmount } = render(
      <UpdatesSettingsSection
        transport={upToDateTransport}
        capabilities={getRbacCapabilities("DesktopUi")}
      />,
    );
    await waitFor(() => {
      expect(upToDateTransport.getUpdateStatusSpy).toHaveBeenCalledTimes(1);
    });
    await user.click(screen.getByTestId("updates-check-now-btn"));
    await waitFor(() => {
      expect(screen.getByTestId("updates-up-to-date")).toBeInTheDocument();
    });
    expect(screen.getByTestId("updates-signature-badge")).toHaveTextContent("Ed25519 verified");
    unmount();

    const rawDownloadedPath = `/state/updates/0.5.0/diskrete-0.5.0-${RLO}x86_64.msi`;
    const revealPath = vi.fn(async (_p: string) => undefined);
    window.__BT_DESKTOP_BRIDGE__ = {
      request: vi.fn(),
      subscribeDeltaSync: vi.fn().mockReturnValue(() => undefined),
      revealPath,
    };

    try {
      const candidateSnap = makeCandidateSnapshot();
      const transport = new MockControlTransport({
        scope: "DesktopUi",
        updateSnapshot: {
          ...candidateSnap,
          candidate: null,
          downloaded: null,
        },
        checkUpdatesResult: candidateSnap,
        downloadUpdateResult: {
          version: "0.5.0",
          tag: "v0.5.0",
          target: "x86_64-pc-windows-msvc",
          filename: `diskrete-0.5.0-${RLO}x86_64.msi`,
          sha256: "b".repeat(64),
          size_bytes: 24 * 1024 * 1024,
          downloaded_path: rawDownloadedPath,
          verified: true,
          already_downloaded: false,
        },
      });

      const { unmount: unmountBridgeSection } = render(
        <UpdatesSettingsSection
          transport={transport}
          capabilities={getRbacCapabilities("DesktopUi")}
          onNotify={vi.fn()}
        />,
      );
      await waitFor(() => {
        expect(transport.getUpdateStatusSpy).toHaveBeenCalledTimes(1);
      });

      await user.click(screen.getByTestId("updates-check-now-btn"));
      await waitFor(() => {
        expect(screen.getByTestId("updates-candidate-card")).toBeInTheDocument();
      });

      expect(screen.getByTestId("updates-effective-manifest-url")).toHaveTextContent(
        "[U+202E:RLO]",
      );
      expect(screen.getByTestId("updates-signature-badge")).toHaveTextContent("Ed25519 verified");
      expect(screen.getByTestId("updates-artifact-filename")).toHaveTextContent("[U+202E:RLO]");
      expect(screen.getByTestId("updates-artifact-filename").textContent).not.toContain(RLO);
      expect(screen.getByTestId("updates-artifact-size")).toHaveTextContent("24.00 MB");
      expect(screen.getByTestId("updates-artifact-sha256")).toHaveTextContent("b".repeat(64));

      await user.click(screen.getByTestId("updates-download-btn"));
      await waitFor(() => {
        expect(transport.downloadUpdateSpy).toHaveBeenCalledWith({
          artifact_filename: `diskrete-0.5.0-${RLO}x86_64.msi`,
        });
      });

      expect(screen.getByTestId("updates-downloaded-card")).toBeInTheDocument();
      expect(screen.getByTestId("updates-download-verified-badge")).toHaveTextContent(
        "SHA-256 verified",
      );
      expect(screen.getByTestId("updates-downloaded-path")).toHaveTextContent("[U+202E:RLO]");
      expect(screen.getByTestId("updates-downloaded-path").textContent).not.toContain(RLO);

      await user.click(screen.getByTestId("updates-reveal-folder-btn"));
      await waitFor(() => {
        expect(revealPath).toHaveBeenCalledWith(rawDownloadedPath);
      });
      unmountBridgeSection();
    } finally {
      delete window.__BT_DESKTOP_BRIDGE__;
    }

    // Without desktop bridge revealPath, Open updates folder is omitted.
    const webTransport = new MockControlTransport({
      scope: "Admin",
      updateSnapshot: makeCandidateSnapshot({
        downloaded: {
          version: "0.5.0",
          tag: "v0.5.0",
          target: "x86_64-pc-windows-msvc",
          filename: "diskrete-0.5.0-x86_64.msi",
          sha256: "b".repeat(64),
          size_bytes: 24 * 1024 * 1024,
          downloaded_path: "/state/updates/0.5.0/diskrete-0.5.0-x86_64.msi",
          verified: true,
          already_downloaded: true,
        },
      }),
    });
    render(
      <UpdatesSettingsSection
        transport={webTransport}
        capabilities={getRbacCapabilities("Admin")}
      />,
    );
    await waitFor(() => {
      expect(screen.getByTestId("updates-downloaded-card")).toBeInTheDocument();
    });
    expect(screen.queryByTestId("updates-reveal-folder-btn")).toBeNull();
  });

  it("displays package_manager_hint and hides download controls in flatpak and package_manager modes", async () => {
    for (const [installMethod, hint] of [
      ["flatpak", "Installed via Flatpak (org.diskrete.Desktop). Update with: flatpak update org.diskrete.Desktop"],
      ["package_manager", "Installed via Homebrew. Update with: brew upgrade diskrete"],
    ] as const) {
      const transport = new MockControlTransport({
        scope: "DesktopUi",
        updateSnapshot: makeCandidateSnapshot({
          install_method: installMethod,
          package_manager_hint: hint,
        }),
      });
      const { unmount } = render(
        <UpdatesSettingsSection
          transport={transport}
          capabilities={getRbacCapabilities("DesktopUi")}
        />,
      );
      await waitFor(() => {
        expect(screen.getByTestId("updates-package-manager-hint")).toHaveTextContent(hint);
      });
      expect(screen.queryByTestId("updates-download-btn")).toBeNull();
      expect(screen.queryByTestId("updates-downloaded-card")).toBeNull();
      unmount();
    }
  });

  it("restricts custom manifest_url editing to Admin and validates HTTPS URLs accessibly", async () => {
    const user = userEvent.setup();
    expect(getRbacCapabilities("DesktopUi").canConfigureUpdateSource).toBe(false);
    expect(getRbacCapabilities("Admin").canConfigureUpdateSource).toBe(true);

    const adminTransport = new MockControlTransport({ scope: "Admin" });
    render(
      <UpdatesSettingsSection
        transport={adminTransport}
        capabilities={getRbacCapabilities("Admin")}
      />,
    );

    await waitFor(() => {
      expect(screen.getByTestId("updates-manifest-url-input")).toBeInTheDocument();
    });

    const urlInput = screen.getByTestId("updates-manifest-url-input") as HTMLInputElement;
    expect(urlInput).toHaveAttribute("aria-invalid", "false");

    await user.type(urlInput, INSECURE_MANIFEST_URL);
    await user.click(screen.getByTestId("updates-save-btn"));

    expect(adminTransport.updateUpdateConfigSpy).not.toHaveBeenCalled();
    expect(urlInput).toHaveAttribute("aria-invalid", "true");
    const errEl = screen.getByTestId("updates-manifest-url-error");
    expect(errEl).toHaveTextContent(/HTTPS/i);
    expect(urlInput.getAttribute("aria-describedby")).toContain(errEl.id);
    expect(document.activeElement).toBe(urlInput);

    await user.clear(urlInput);
    await user.type(urlInput, CUSTOM_MANIFEST_URL);
    await user.click(screen.getByTestId("updates-save-btn"));

    await waitFor(() => {
      expect(adminTransport.updateUpdateConfigSpy).toHaveBeenCalledWith({
        auto_check_enabled: false,
        check_interval_hours: 24,
        manifest_url: CUSTOM_MANIFEST_URL,
      });
    });

    await user.clear(urlInput);
    await user.click(screen.getByTestId("updates-save-btn"));
    await waitFor(() => {
      expect(adminTransport.updateUpdateConfigSpy).toHaveBeenLastCalledWith({
        auto_check_enabled: false,
        check_interval_hours: 24,
        clear_manifest_url: true,
      });
    });
  });

  it("hides Updates tab and section for ReadOnly, StreamOnly, StandardRemote, and ArrAutomation", async () => {
    for (const deniedScope of [
      "ReadOnly",
      "StreamOnly",
      "StandardRemote",
      "ArrAutomation",
    ] as RbacScope[]) {
      expect(getRbacCapabilities(deniedScope).canManageUpdates).toBe(false);
      expect(getRbacCapabilities(deniedScope).canConfigureUpdateSource).toBe(false);

      const deniedTransport = new MockControlTransport({ scope: deniedScope });
      const { container, unmount } = render(
        <UpdatesSettingsSection
          transport={deniedTransport}
          capabilities={getRbacCapabilities(deniedScope)}
        />,
      );
      expect(container).toBeEmptyDOMElement();
      expect(deniedTransport.getUpdateStatusSpy).not.toHaveBeenCalled();
      unmount();

      const { unmount: unmountApp } = render(
        <App
          transport={deniedTransport}
          initialSettings={DEFAULT_APP_SETTINGS}
          initialWizardOpen={false}
          initialView="settings"
        />,
      );
      expect(screen.queryByRole("tab", { name: "Updates" })).toBeNull();
      unmountApp();
    }

    const user = userEvent.setup();
    const desktopTransport = new MockControlTransport({ scope: "DesktopUi" });
    render(
      <App
        transport={desktopTransport}
        initialSettings={DEFAULT_APP_SETTINGS}
        initialWizardOpen={false}
        initialView="settings"
      />,
    );
    const updatesTab = screen.getByRole("tab", { name: "Updates" });
    await user.click(updatesTab);
    await waitFor(() => {
      expect(screen.getByTestId("updates-settings-section")).toBeInTheDocument();
    });
  });

  it("wires HttpControlTransport and DesktopBridgeControlTransport to system update endpoints", async () => {
    const snap = makeCandidateSnapshot();
    const dlReport = {
      version: "0.5.0",
      tag: "v0.5.0",
      target: "x86_64-pc-windows-msvc",
      filename: "diskrete-0.5.0-x86_64.msi",
      sha256: "b".repeat(64),
      size_bytes: 1024,
      downloaded_path: "/state/updates/0.5.0/diskrete-0.5.0-x86_64.msi",
      verified: true,
      already_downloaded: false,
    };

    const fetchMock = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(new Response(JSON.stringify(snap), { status: 200 }))
      .mockResolvedValueOnce(new Response(JSON.stringify(snap), { status: 200 }))
      .mockResolvedValueOnce(new Response(JSON.stringify(snap), { status: 200 }))
      .mockResolvedValueOnce(new Response(JSON.stringify(dlReport), { status: 200 }));

    const http = new HttpControlTransport({
      baseUrl: "/app",
      initialScope: "Admin",
      initialAuthenticated: true,
      fetchFn: fetchMock,
    });

    await http.getUpdateStatus();
    expect(fetchMock).toHaveBeenNthCalledWith(
      1,
      "/app/api/v1/system/updates",
      expect.objectContaining({ method: "GET" }),
    );

    await http.updateUpdateConfig({ auto_check_enabled: true, check_interval_hours: 12 });
    expect(fetchMock).toHaveBeenNthCalledWith(
      2,
      "/app/api/v1/system/updates/config",
      expect.objectContaining({ method: "PUT" }),
    );

    await http.checkForUpdates();
    expect(fetchMock).toHaveBeenNthCalledWith(
      3,
      "/app/api/v1/system/updates/check",
      expect.objectContaining({ method: "POST" }),
    );

    await http.downloadUpdate({ artifact_filename: "diskrete-0.5.0-x86_64.msi" });
    expect(fetchMock).toHaveBeenNthCalledWith(
      4,
      "/app/api/v1/system/updates/download",
      expect.objectContaining({ method: "POST" }),
    );

    const reqSpy = vi
      .fn()
      .mockResolvedValueOnce({ status: 200, data: snap })
      .mockResolvedValueOnce({ status: 200, data: snap })
      .mockResolvedValueOnce({ status: 200, data: snap })
      .mockResolvedValueOnce({ status: 200, data: dlReport });
    const bridge: BtDesktopBridge = {
      request: reqSpy,
      subscribeDeltaSync: vi.fn().mockReturnValue(() => undefined),
    };
    const ipc = new DesktopBridgeControlTransport(bridge);

    await ipc.getUpdateStatus();
    expect(reqSpy).toHaveBeenNthCalledWith(1, { method: "GET", path: "/api/v1/system/updates" });

    await ipc.updateUpdateConfig({ auto_check_enabled: true });
    expect(reqSpy).toHaveBeenNthCalledWith(2, {
      method: "PUT",
      path: "/api/v1/system/updates/config",
      body: { auto_check_enabled: true },
    });

    await ipc.checkForUpdates();
    expect(reqSpy).toHaveBeenNthCalledWith(3, {
      method: "POST",
      path: "/api/v1/system/updates/check",
      body: {},
    });

    await ipc.downloadUpdate({ artifact_filename: "diskrete-0.5.0-x86_64.msi" });
    expect(reqSpy).toHaveBeenNthCalledWith(4, {
      method: "POST",
      path: "/api/v1/system/updates/download",
      body: { artifact_filename: "diskrete-0.5.0-x86_64.msi" },
    });
  });

  it("supports one-click Update and restart plus Restart to update in Settings and sidebar when supported", async () => {
    const user = userEvent.setup();
    const exeName = `Diskrete_0.5.0_x64-setup.exe`;
    const installVerifiedUpdate = vi.fn(async () => undefined);
    const revealPath = vi.fn(async (_p: string) => undefined);
    window.__BT_DESKTOP_BRIDGE__ = {
      request: vi.fn(),
      subscribeDeltaSync: vi.fn().mockReturnValue(() => undefined),
      revealPath,
      installVerifiedUpdate,
    };

    try {
      const candidateSnap = makeCandidateSnapshot({
        candidate: {
          version: "0.5.0",
          tag: "v0.5.0",
          published_at: "2026-12-09T12:00:00Z",
          seq: 4,
          expires_at: null,
          is_newer_than_current: true,
          signature_verified: true,
          manifest_sha256: "a".repeat(64),
          recommended_artifact: {
            target: "x86_64-pc-windows-msvc",
            filename: exeName,
            sha256: "b".repeat(64),
            size_bytes: 13 * 1024 * 1024,
          },
          artifacts: [
            {
              target: "x86_64-pc-windows-msvc",
              filename: exeName,
              sha256: "b".repeat(64),
              size_bytes: 13 * 1024 * 1024,
            },
          ],
        },
        downloaded: null,
      });

      const downloadReport = {
        version: "0.5.0",
        tag: "v0.5.0",
        target: "x86_64-pc-windows-msvc",
        filename: exeName,
        sha256: "b".repeat(64),
        size_bytes: 13 * 1024 * 1024,
        downloaded_path: `C:\\Users\\demo\\AppData\\Local\\Diskrete\\updates\\0.5.0\\${exeName}`,
        verified: true,
        already_downloaded: false,
      };

      const transport = new MockControlTransport({
        scope: "DesktopUi",
        updateSnapshot: candidateSnap,
        downloadUpdateResult: downloadReport,
      });

      const { unmount } = render(
        <UpdatesSettingsSection
          transport={transport}
          capabilities={getRbacCapabilities("DesktopUi")}
          canApplyInPlaceUpdate={true}
        />,
      );

      await waitFor(() => {
        expect(screen.getByTestId("updates-install-now-btn")).toBeInTheDocument();
      });
      expect(screen.getByTestId("updates-install-now-btn")).toHaveTextContent("Update and restart");
      expect(screen.getByTestId("updates-download-btn")).toHaveTextContent("Download only");

      await user.click(screen.getByTestId("updates-install-now-btn"));
      await waitFor(() => {
        expect(transport.downloadUpdateSpy).toHaveBeenCalledWith({
          artifact_filename: exeName,
        });
        expect(installVerifiedUpdate).toHaveBeenCalledTimes(1);
      });
      unmount();

      // When the verified installer is already staged, both Settings and the sidebar offer Restart to update.
      installVerifiedUpdate.mockClear();
      const stagedSnap: UpdateStatusSnapshot = {
        ...candidateSnap,
        downloaded: { ...downloadReport, already_downloaded: true },
      };
      const stagedTransport = new MockControlTransport({
        scope: "DesktopUi",
        updateSnapshot: stagedSnap,
      });

      const { unmount: unmountStaged } = render(
        <UpdatesSettingsSection
          transport={stagedTransport}
          capabilities={getRbacCapabilities("DesktopUi")}
          canApplyInPlaceUpdate={true}
        />,
      );
      await waitFor(() => {
        expect(screen.getByTestId("updates-restart-apply-btn")).toBeInTheDocument();
      });
      expect(screen.getByTestId("updates-reveal-folder-btn")).toBeInTheDocument();
      await user.click(screen.getByTestId("updates-restart-apply-btn"));
      await waitFor(() => {
        expect(installVerifiedUpdate).toHaveBeenCalledTimes(1);
      });
      unmountStaged();

      // Sidebar in App shows compact "Restart to update (0.5.0)" when staged and invokes installVerifiedUpdate.
      installVerifiedUpdate.mockClear();
      const { unmount: unmountApp } = render(
        <App
          transport={stagedTransport}
          initialSettings={DEFAULT_APP_SETTINGS}
          initialWizardOpen={false}
          initialView="torrents"
        />,
      );
      const sidebarRestartBtn = await screen.findByTestId("sidebar-restart-update-btn");
      expect(sidebarRestartBtn).toHaveTextContent("Restart to update (0.5.0)");
      await user.click(sidebarRestartBtn);
      await waitFor(() => {
        expect(installVerifiedUpdate).toHaveBeenCalledTimes(1);
      });
      unmountApp();

      // When canApplyInPlaceUpdate is false (e.g. .deb/.rpm/remote), in-place restart controls stay hidden.
      const { unmount: unmountUnsupported } = render(
        <UpdatesSettingsSection
          transport={stagedTransport}
          capabilities={getRbacCapabilities("DesktopUi")}
          canApplyInPlaceUpdate={false}
        />,
      );
      await waitFor(() => {
        expect(screen.getByTestId("updates-downloaded-card")).toBeInTheDocument();
      });
      expect(screen.queryByTestId("updates-install-now-btn")).toBeNull();
      expect(screen.queryByTestId("updates-restart-apply-btn")).toBeNull();
      expect(screen.getByTestId("updates-download-btn")).toHaveTextContent(
        "Download verified installer",
      );
      unmountUnsupported();

      // If native confirmation is canceled or installVerifiedUpdate rejects, the UI surfaces the
      // error and re-enables the button cleanly instead of getting stuck.
      installVerifiedUpdate.mockRejectedValueOnce(new Error("update installation canceled by user"));
      const { unmount: unmountCancel } = render(
        <UpdatesSettingsSection
          transport={stagedTransport}
          capabilities={getRbacCapabilities("DesktopUi")}
          canApplyInPlaceUpdate={true}
        />,
      );
      const cancelBtn = await screen.findByTestId("updates-restart-apply-btn");
      await user.click(cancelBtn);
      await waitFor(() => {
        expect(screen.getByTestId("updates-action-error")).toHaveTextContent(
          /update installation canceled by user/i,
        );
      });
      expect(cancelBtn).not.toBeDisabled();
      unmountCancel();
    } finally {
      delete window.__BT_DESKTOP_BRIDGE__;
    }
  });
});
