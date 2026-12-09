import { describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { CreateTorrentModal } from "../components/CreateTorrentModal";
import { getRbacCapabilities } from "../security/rbac";
import type { ControlTransport } from "../transport/ControlTransport";
import type { CreateTorrentResponse, RbacScope } from "../types/api";
import { App } from "../App";
import { DEFAULT_APP_SETTINGS } from "../types/settings";

function makeCreatorTransport(
  scope: RbacScope,
  overrides: Partial<ControlTransport> = {},
): ControlTransport {
  return {
    mode: "https",
    getSessionContext: () => ({
      mode: "https",
      authenticated: true,
      scope,
      isLocalIpc: false,
      basePath: "",
      approvedSaveRoots: ["/srv/downloads"],
      allowStandardRemoteDeleteFiles: false,
    }),
    setCredentials: vi.fn(),
    clearCredentials: vi.fn(),
    health: vi.fn(),
    pair: vi.fn(),
    login: vi.fn(),
    createPairQr: vi.fn(),
    listTokens: vi.fn(),
    mintToken: vi.fn(),
    revokeToken: vi.fn(),
    getStatus: vi.fn(async () => ({
      client_version: "0.3.0",
      compartment_policy: "Clearnet",
      compartment_ready: true,
      client_ip: "127.0.0.1",
      restart_required: false,
      respawn_required: false,
      require_local_ipc_auth: false,
      allow_standard_remote_delete_files: false,
      enable_qbt_compat: false,
      approved_save_roots: ["/srv/downloads"],
      privacy_health: {
        compartment_mode: "clearnet",
        compartment_ready: true,
        bound_interface: null,
        dns_policy: "InterfaceDnsOnly",
        ipv6_leak_risk: false,
        encrypted_peers: 0,
        total_peers: 0,
        mse_fallback_peers: 0,
        blocked_internal_peers: 0,
        vpn_nat_pmp_enabled: false,
      },
      stats: {
        rid: 1,
        total_torrents: 0,
        active_torrents: 0,
        paused_torrents: 0,
        seeding_torrents: 0,
        error_torrents: 0,
        total_download_rate_bps: 0,
        total_upload_rate_bps: 0,
        total_downloaded: 0,
        total_uploaded: 0,
        connected_peers: 0,
      },
    })),
    listTorrents: vi.fn(async () => ({
      rid: 1,
      total_torrents: 0,
      total_matching: 0,
      offset: 0,
      limit: 50,
      items: [],
    })),
    addTorrent: vi.fn(async () => ({ id: 1, rid: 2 })),
    getTorrent: vi.fn(),
    getTorrentFiles: vi.fn(),
    pauseTorrent: vi.fn(),
    resumeTorrent: vi.fn(),
    recheckTorrent: vi.fn(),
    setTorrentOptions: vi.fn(),
    removeTorrent: vi.fn(),
    updateAdminNetwork: vi.fn(),
    updateAdminHooks: vi.fn(),
    getAdminSecrets: vi.fn(),
    shutdownDaemon: vi.fn(),
    subscribeDeltaSync: () => () => {},
    resolveStreamUrl: () => null,
    ...overrides,
  };
}

describe("CreateTorrentModal & RBAC", () => {
  it("validates empty source path with aria-invalid and builds tiered request payload", async () => {
    const sampleResp: CreateTorrentResponse = {
      torrent_base64: btoa("d4:infod4:name4:testee"),
      name: "album-flac",
      format: "hybrid",
      info_hash_v1: "a".repeat(40),
      info_hash_v2: "b".repeat(64),
      is_single_file: false,
      is_private: true,
      source: "RED",
      total_size: 4096,
      piece_length: 16384,
      piece_count: 1,
      file_count: 3,
      excluded_count: 1,
      excluded_sample: [".DS_Store"],
      skipped_symlinks: 0,
      magnet_uri: null,
      warnings: ["private=1 with v2/hybrid format: verify tracker support"],
      seeded_torrent_id: 42,
      rid: 5,
    };
    const createTorrent = vi.fn(async () => sampleResp);
    const onCreatedSeed = vi.fn();
    const transport = makeCreatorTransport("Admin", { createTorrent });

    render(
      <CreateTorrentModal
        open={true}
        transport={transport}
        capabilities={getRbacCapabilities("Admin")}
        approvedSaveRoots={["/srv/downloads"]}
        onCreatedSeed={onCreatedSeed}
        onClose={() => {}}
      />,
    );

    // Submitting with empty source path flags aria-invalid and blocks submission.
    fireEvent.click(screen.getByTestId("submit-create-torrent-btn"));
    expect(screen.getByTestId("create-source-path-input").getAttribute("aria-invalid")).toBe(
      "true",
    );
    expect(createTorrent).not.toHaveBeenCalled();

    fireEvent.change(screen.getByTestId("create-source-path-input"), {
      target: { value: "/srv/downloads/album-flac" },
    });
    expect(screen.getByTestId("create-source-path-input").getAttribute("aria-invalid")).toBeNull();

    fireEvent.click(screen.getByTestId("create-format-hybrid"));
    fireEvent.click(screen.getByTestId("create-private-checkbox"));
    expect(screen.getByTestId("create-private-v2-warn")).toBeTruthy();

    fireEvent.change(screen.getByTestId("create-source-tag-input"), {
      target: { value: "RED" },
    });
    fireEvent.change(screen.getByTestId("create-trackers-textarea"), {
      target: {
        value: "https://t1.example/announce\n\nhttps://t2.example/announce",
      },
    });
    fireEvent.change(screen.getByTestId("create-exclude-globs-input"), {
      target: { value: "*.log, *.nfo" },
    });
    fireEvent.click(screen.getByTestId("create-start-seeding-checkbox"));
    fireEvent.click(screen.getByTestId("submit-create-torrent-btn"));

    await waitFor(() => expect(createTorrent).toHaveBeenCalledTimes(1));
    expect(createTorrent).toHaveBeenCalledWith(
      expect.objectContaining({
        source_path: "/srv/downloads/album-flac",
        format: "hybrid",
        is_private: true,
        source: "RED",
        tracker_tiers: [["https://t1.example/announce"], ["https://t2.example/announce"]],
        exclude_globs: ["*.log", "*.nfo"],
        start_seeding: true,
      }),
    );

    const card = await screen.findByTestId("create-result-card");
    expect(card.textContent).toContain("album-flac");
    expect(card.textContent).toContain("a".repeat(40));
    expect(card.textContent).toContain("b".repeat(64));
    expect(screen.getByTestId("create-download-torrent-btn")).toBeTruthy();
    // Private torrent omits magnet_uri and hides Copy Magnet button.
    expect(screen.queryByTestId("create-copy-magnet-btn")).toBeNull();
    expect(screen.getByTestId("create-seeded-badge").textContent).toContain("#42");
    expect(onCreatedSeed).toHaveBeenCalledWith(42);
  });

  it("gates Create Torrent RBAC capability and hides button for ReadOnly and ArrAutomation", () => {
    expect(getRbacCapabilities("Admin").canCreateTorrent).toBe(true);
    expect(getRbacCapabilities("DesktopUi").canCreateTorrent).toBe(true);
    expect(getRbacCapabilities("StandardRemote").canCreateTorrent).toBe(true);
    expect(getRbacCapabilities("ReadOnly").canCreateTorrent).toBe(false);
    expect(getRbacCapabilities("StreamOnly").canCreateTorrent).toBe(false);
    expect(getRbacCapabilities("ArrAutomation").canCreateTorrent).toBe(false);

    const createMock = vi.fn();
    const roTransport = makeCreatorTransport("ReadOnly", { createTorrent: createMock });
    const roView = render(
      <App
        transport={roTransport}
        initialSettings={DEFAULT_APP_SETTINGS}
        initialWizardOpen={false}
      />,
    );
    expect(roView.queryByTestId("open-create-torrent-btn")).toBeNull();
    roView.unmount();

    const arrTransport = makeCreatorTransport("ArrAutomation", { createTorrent: createMock });
    const arrView = render(
      <App
        transport={arrTransport}
        initialSettings={DEFAULT_APP_SETTINGS}
        initialWizardOpen={false}
      />,
    );
    expect(arrView.queryByTestId("open-create-torrent-btn")).toBeNull();
    arrView.unmount();
  });
});
