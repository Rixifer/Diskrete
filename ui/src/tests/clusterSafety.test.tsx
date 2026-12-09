import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";
import App from "../App";
import { ClusterDeleteModal } from "../components/ClusterDeleteModal";
import { ClusterRelocateModal } from "../components/ClusterRelocateModal";
import { ClusterSafetySection } from "../components/ClusterSafetySection";
import { InspectorPanel } from "../components/InspectorPanel";
import { getRbacCapabilities } from "../security/rbac";
import { ApiTransportError, type BtDesktopBridge } from "../transport/ControlTransport";
import { DesktopBridgeControlTransport } from "../transport/DesktopBridgeTransport";
import { HttpControlTransport } from "../transport/HttpControlTransport";
import type { RbacScope, TorrentClusterView } from "../types/api";
import { DEFAULT_APP_SETTINGS } from "../types/settings";
import { makeSyntheticTorrent, MockControlTransport } from "./mockTransport";

const RLO = "\u202E";

function makeLinkedCluster(torrentId: number): TorrentClusterView {
  return {
    torrent_id: torrentId,
    linked_siblings: [
      {
        torrent_id: 202,
        name: `Sibling-Release-${RLO}fdp.exe`,
        save_path: `/downloads/cross${RLO}seed`,
        shared_file_count: 2,
        shared_bytes: 2048,
        same_path_overlap: true,
      },
    ],
    shared_files: [
      {
        rel_path: `Season1/Episode01${RLO}mkv.exe`,
        device_id: 42,
        file_id_hex: "0000000000000000000000000000cafe",
        link_count: 2,
        size_bytes: 2048,
        same_path_overlap: true,
        sibling_torrent_ids: [202],
      },
    ],
    total_shared_bytes: 2048,
    has_same_path_overlap: true,
    device_id: 42,
  };
}

describe("Linked Cluster Safety, Relocate & Sibling-Safe Delete UI", () => {
  it("renders cluster sibling badges, same-path indicator, and BiDi-escaped paths in InspectorPanel", async () => {
    const t1 = makeSyntheticTorrent(101, { name: "Main-Show.mkv", save_path: "/downloads/tv" });
    const transport = new MockControlTransport({
      scope: "DesktopUi",
      torrents: [t1],
      clustersByTorrent: {
        101: makeLinkedCluster(101),
      },
    });

    const { rerender } = render(
      <InspectorPanel
        torrent={t1}
        transport={transport}
        capabilities={getRbacCapabilities("DesktopUi")}
        approvedSaveRoots={["/downloads", "/media/tv"]}
        onPause={vi.fn()}
        onResume={vi.fn()}
        onRecheck={vi.fn()}
        onRemove={vi.fn()}
      />,
    );

    await waitFor(() => {
      expect(transport.getTorrentClusterSpy).toHaveBeenCalledWith(101);
    });
    expect(screen.getByTestId("cluster-sibling-count-badge")).toHaveTextContent("1 linked sibling");
    expect(screen.getByTestId("cluster-shared-files-badge")).toHaveTextContent("1 shared file");
    expect(screen.getByTestId("cluster-shared-bytes-badge")).toHaveTextContent("2.00 KB shared");
    expect(screen.getByTestId("cluster-same-path-badge")).toHaveTextContent("Same-path overlap");
    expect(screen.getByTestId("cluster-relocate-open-btn")).toBeInTheDocument();

    const siblingsText = screen.getByTestId("cluster-siblings-list").textContent ?? "";
    const filesText = screen.getByTestId("cluster-shared-files-list").textContent ?? "";
    expect(siblingsText).toContain("[U+202E:RLO]");
    expect(filesText).toContain("[U+202E:RLO]");
    expect(siblingsText).not.toContain(RLO);
    expect(filesText).not.toContain(RLO);
    expect(screen.getByTestId("cluster-sibling-overlap-202")).toHaveTextContent("Same path");

    // Standalone torrent displays standalone badge.
    const tStandalone = makeSyntheticTorrent(109, { name: "Solo.iso", save_path: "/downloads" });
    rerender(
      <InspectorPanel
        torrent={tStandalone}
        transport={transport}
        capabilities={getRbacCapabilities("DesktopUi")}
        approvedSaveRoots={["/downloads"]}
        onPause={vi.fn()}
        onResume={vi.fn()}
        onRecheck={vi.fn()}
        onRemove={vi.fn()}
      />,
    );
    await waitFor(() => {
      expect(screen.getByTestId("cluster-standalone-badge")).toHaveTextContent(
        "Standalone (0 linked siblings)",
      );
    });
  });

  it("enforces RBAC across all 6 scopes for cluster inspection, relocation, and full-cluster delete", async () => {
    const t1 = makeSyntheticTorrent(101);
    const cluster = makeLinkedCluster(101);

    // ReadOnly & StreamOnly cannot inspect or relocate.
    for (const noInspectScope of ["ReadOnly", "StreamOnly"] as RbacScope[]) {
      const caps = getRbacCapabilities(noInspectScope);
      expect(caps.canInspectCluster).toBe(false);
      expect(caps.canManageAutomation).toBe(false);

      const deniedTransport = new MockControlTransport({
        scope: noInspectScope,
        torrents: [t1],
        clustersByTorrent: { 101: cluster },
      });
      const { unmount } = render(
        <ClusterSafetySection
          torrent={t1}
          transport={deniedTransport}
          capabilities={caps}
          approvedSaveRoots={["/downloads"]}
        />,
      );
      expect(screen.getByTestId("cluster-inspect-rbac-denied")).toBeInTheDocument();
      expect(screen.queryByTestId("cluster-relocate-open-btn")).toBeNull();
      expect(deniedTransport.getTorrentClusterSpy).not.toHaveBeenCalled();
      unmount();
    }

    // StandardRemote & ArrAutomation can inspect, but cannot relocate or delete_entire_cluster.
    for (const inspectOnlyScope of ["StandardRemote", "ArrAutomation"] as RbacScope[]) {
      const caps = getRbacCapabilities(inspectOnlyScope);
      expect(caps.canInspectCluster).toBe(true);
      expect(caps.canManageAutomation).toBe(false);

      const scopedTransport = new MockControlTransport({
        scope: inspectOnlyScope,
        torrents: [t1],
        clustersByTorrent: { 101: cluster },
      });

      const { unmount: unmountSection } = render(
        <ClusterSafetySection
          torrent={t1}
          transport={scopedTransport}
          capabilities={caps}
          approvedSaveRoots={["/downloads"]}
        />,
      );
      await waitFor(() => {
        expect(screen.getByTestId("cluster-sibling-count-badge")).toBeInTheDocument();
      });
      expect(screen.queryByTestId("cluster-relocate-open-btn")).toBeNull();
      expect(screen.getByTestId("cluster-relocate-rbac-note")).toBeInTheDocument();
      unmountSection();

      const { unmount: unmountRelocate } = render(
        <ClusterRelocateModal
          open={true}
          torrent={t1}
          cluster={cluster}
          transport={scopedTransport}
          capabilities={caps}
          approvedSaveRoots={["/downloads"]}
          onClose={vi.fn()}
        />,
      );
      expect(screen.getByTestId("cluster-relocate-rbac-denied")).toBeInTheDocument();
      expect(screen.queryByTestId("cluster-relocate-form")).toBeNull();
      unmountRelocate();

      const { unmount: unmountDelete } = render(
        <ClusterDeleteModal
          target={{ torrentId: 101, torrentName: t1.name, initialCluster: cluster }}
          transport={scopedTransport}
          capabilities={caps}
          onDeleted={vi.fn()}
          onClose={vi.fn()}
        />,
      );
      expect(
        (screen.getByTestId("cluster-delete-mode-unlink") as HTMLInputElement).checked,
      ).toBe(true);
      expect(screen.queryByTestId("cluster-delete-mode-entire")).toBeNull();
      expect(screen.getByTestId("cluster-delete-entire-rbac-note")).toBeInTheDocument();
      unmountDelete();
    }

    // DesktopUi & Admin can inspect, relocate, and delete_entire_cluster.
    for (const privilegedScope of ["DesktopUi", "Admin"] as RbacScope[]) {
      const caps = getRbacCapabilities(privilegedScope);
      expect(caps.canInspectCluster).toBe(true);
      expect(caps.canManageAutomation).toBe(true);
    }
  });

  it("validates ClusterRelocateModal destination, focuses invalid field, and renders moved-member results", async () => {
    const user = userEvent.setup();
    const t1 = makeSyntheticTorrent(101, { name: "Movie-Cluster.mkv", save_path: "/downloads/in" });
    const cluster = makeLinkedCluster(101);
    const transport = new MockControlTransport({
      scope: "Admin",
      torrents: [t1],
      clustersByTorrent: { 101: cluster },
      relocateClusterResult: {
        torrent_id: 101,
        destination: "/media/movies/archived",
        moved_members: [
          {
            torrent_id: 101,
            name: "Movie-Cluster.mkv",
            old_save_path: "/downloads/in",
            new_save_path: "/media/movies/archived",
            was_paused: false,
          },
          {
            torrent_id: 202,
            name: `Sibling-${RLO}fdp.exe`,
            old_save_path: "/downloads/cross",
            new_save_path: "/media/movies/archived/sub",
            was_paused: true,
          },
        ],
        unique_identities: 2,
        same_volume_linked: 3,
        same_volume_renamed: 1,
        cross_volume_copied: 2,
        cross_volume_linked: 0,
        unchanged: 0,
        bytes_copied: 4096,
        rid: 9,
      },
    });

    const onRelocated = vi.fn();
    render(
      <ClusterRelocateModal
        open={true}
        torrent={t1}
        cluster={cluster}
        transport={transport}
        capabilities={getRbacCapabilities("Admin")}
        approvedSaveRoots={["/downloads", "/media/movies"]}
        onRelocated={onRelocated}
        onNotify={vi.fn()}
        onClose={vi.fn()}
      />,
    );

    const destInput = screen.getByTestId("cluster-relocate-dest-input") as HTMLInputElement;
    const submitBtn = screen.getByTestId("cluster-relocate-submit-btn");

    // Empty submit sets aria-invalid and focuses destInput.
    await user.click(submitBtn);
    expect(transport.relocateTorrentClusterSpy).not.toHaveBeenCalled();
    expect(destInput).toHaveAttribute("aria-invalid", "true");
    expect(document.activeElement).toBe(destInput);
    expect(screen.getByTestId("cluster-relocate-dest-error")).toHaveTextContent(/required/i);

    // Traversal segment '..' is blocked and focused.
    await user.type(destInput, "/downloads/../escape");
    await user.click(submitBtn);
    expect(transport.relocateTorrentClusterSpy).not.toHaveBeenCalled();
    expect(destInput).toHaveAttribute("aria-invalid", "true");
    expect(document.activeElement).toBe(destInput);
    expect(screen.getByTestId("cluster-relocate-dest-error")).toHaveTextContent(/\.\./);

    // Fix destination, toggle force_cross_volume_copy, and submit.
    await user.clear(destInput);
    await user.type(destInput, "/media/movies/archived");
    await user.click(screen.getByTestId("cluster-relocate-cross-volume-checkbox"));
    await user.click(submitBtn);

    await waitFor(() => {
      expect(transport.relocateTorrentClusterSpy).toHaveBeenCalledWith(101, {
        dest: "/media/movies/archived",
        force_cross_volume_copy: true,
      });
    });
    expect(onRelocated).toHaveBeenCalledTimes(1);
    expect(screen.getByTestId("cluster-relocate-same-vol-linked")).toHaveTextContent(
      "Same-volume linked: 3",
    );
    expect(screen.getByTestId("cluster-relocate-same-vol-renamed")).toHaveTextContent(
      "Same-volume renamed: 1",
    );
    expect(screen.getByTestId("cluster-relocate-cross-vol-copied")).toHaveTextContent(
      "Cross-volume copied: 2",
    );
    const membersText = screen.getByTestId("cluster-relocate-members").textContent ?? "";
    expect(membersText).toContain("[U+202E:RLO]");
    expect(membersText).not.toContain(RLO);
  });

  it("opens sibling-safe delete modal via pre-check and 409 fallback, defaulting to unlink_torrent_only and guarding delete_entire_cluster", async () => {
    const user = userEvent.setup();
    const t1 = makeSyntheticTorrent(101, { name: "Clustered-Parent.mkv", save_path: "/downloads" });
    const cluster = makeLinkedCluster(101);

    // 1. Proactive pre-check from App inspector Delete Files button.
    const proactiveTransport = new MockControlTransport({
      scope: "Admin",
      torrents: [t1],
      clustersByTorrent: { 101: cluster },
    });

    const { unmount } = render(
      <App
        transport={proactiveTransport}
        initialSettings={DEFAULT_APP_SETTINGS}
        initialWizardOpen={false}
        initialView="torrents"
        isMobileLayoutOverride={false}
      />,
    );

    await user.click(await screen.findByText("Clustered-Parent.mkv"));
    await waitFor(() => {
      expect(screen.getByTestId("cluster-sibling-count-badge")).toBeInTheDocument();
    });

    await user.click(screen.getByRole("button", { name: "Delete Files" }));
    expect(proactiveTransport.removeTorrentSpy).not.toHaveBeenCalled();
    expect(screen.getByTestId("cluster-delete-modal")).toBeInTheDocument();

    const unlinkRadio = screen.getByTestId("cluster-delete-mode-unlink") as HTMLInputElement;
    const entireRadio = screen.getByTestId("cluster-delete-mode-entire") as HTMLInputElement;
    expect(unlinkRadio.checked).toBe(true);
    expect(entireRadio.checked).toBe(false);

    const siblingsText = screen.getByTestId("cluster-delete-siblings").textContent ?? "";
    expect(siblingsText).toContain("[U+202E:RLO]");
    expect(siblingsText).not.toContain(RLO);

    // Selecting delete_entire_cluster without confirmation checkbox blocks & focuses checkbox.
    await user.click(entireRadio);
    expect(screen.getByTestId("cluster-delete-entire-warning")).toBeInTheDocument();
    const confirmBox = screen.getByTestId("cluster-delete-entire-confirm") as HTMLInputElement;
    await user.click(screen.getByTestId("cluster-delete-submit-btn"));
    expect(proactiveTransport.removeTorrentSpy).not.toHaveBeenCalled();
    expect(confirmBox).toHaveAttribute("aria-invalid", "true");
    expect(document.activeElement).toBe(confirmBox);

    // Switching back to default unlink_torrent_only executes sibling-safe unlink.
    await user.click(unlinkRadio);
    await user.click(screen.getByTestId("cluster-delete-submit-btn"));
    await waitFor(() => {
      expect(proactiveTransport.removeTorrentSpy).toHaveBeenCalledWith(
        101,
        true,
        "unlink_torrent_only",
      );
    });
    await waitFor(() => {
      expect(screen.queryByTestId("cluster-delete-modal")).toBeNull();
    });
    unmount();

    // 2. Reactive 409 linked_cluster_conflict fallback when pre-check saw no siblings.
    const conflictTransport = new MockControlTransport({
      scope: "Admin",
      torrents: [t1],
    });
    conflictTransport.removeTorrent = vi
      .fn()
      .mockRejectedValueOnce(
        new ApiTransportError(409, {
          error: "linked_cluster_conflict",
          code: "linked_cluster_conflict",
          message: "torrent 101 shares files with 1 linked sibling torrent(s)",
          torrent_id: 101,
          siblings: cluster.linked_siblings,
        }),
      )
      .mockResolvedValueOnce({
        id: 101,
        removed: true,
        rid: 4,
        delete_mode: "delete_entire_cluster",
        removed_ids: [101, 202],
        unlinked_files: 2,
        preserved_shared_paths: 0,
      });

    render(
      <App
        transport={conflictTransport}
        initialSettings={DEFAULT_APP_SETTINGS}
        initialWizardOpen={false}
        initialView="torrents"
        isMobileLayoutOverride={false}
      />,
    );

    await user.click(await screen.findByText("Clustered-Parent.mkv"));
    await waitFor(() => {
      expect(screen.getByTestId("cluster-standalone-badge")).toBeInTheDocument();
    });

    await user.click(screen.getByRole("button", { name: "Delete Files" }));
    await waitFor(() => {
      expect(screen.getByTestId("cluster-delete-conflict-banner")).toBeInTheDocument();
    });
    expect(screen.getByTestId("cluster-delete-siblings")).toHaveTextContent("[U+202E:RLO]");
    expect(
      (screen.getByTestId("cluster-delete-mode-unlink") as HTMLInputElement).checked,
    ).toBe(true);

    // Explicit delete_entire_cluster with confirmation succeeds.
    await user.click(screen.getByTestId("cluster-delete-mode-entire"));
    await user.click(screen.getByTestId("cluster-delete-entire-confirm"));
    await user.click(screen.getByTestId("cluster-delete-submit-btn"));

    await waitFor(() => {
      expect(conflictTransport.removeTorrent).toHaveBeenLastCalledWith(
        101,
        true,
        "delete_entire_cluster",
      );
    });
    await waitFor(() => {
      expect(screen.queryByTestId("cluster-delete-modal")).toBeNull();
    });
  });

  it("wires HttpControlTransport and DesktopBridgeControlTransport to cluster endpoints and 409 conflicts", async () => {
    const clusterView = makeLinkedCluster(15);
    const fetchMock = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(new Response(JSON.stringify(clusterView), { status: 200 }))
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({
            torrent_id: 15,
            destination: "/media/tv",
            moved_members: [],
            unique_identities: 1,
            same_volume_linked: 1,
            same_volume_renamed: 0,
            cross_volume_copied: 0,
            cross_volume_linked: 0,
            unchanged: 0,
            bytes_copied: 0,
            rid: 10,
          }),
          { status: 200 },
        ),
      )
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({
            error: "linked_cluster_conflict",
            code: "linked_cluster_conflict",
            message: "torrent 15 shares files with 1 linked sibling torrent(s)",
            torrent_id: 15,
            siblings: clusterView.linked_siblings,
          }),
          { status: 409 },
        ),
      )
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({
            id: 15,
            removed: true,
            rid: 11,
            delete_mode: "unlink_torrent_only",
            removed_ids: [15],
            unlinked_files: 0,
            preserved_shared_paths: 1,
          }),
          { status: 200 },
        ),
      );

    const http = new HttpControlTransport({
      baseUrl: "/app",
      initialScope: "Admin",
      initialAuthenticated: true,
      fetchFn: fetchMock,
    });

    const view = await http.getTorrentCluster(15);
    expect(view.linked_siblings).toHaveLength(1);
    expect(fetchMock).toHaveBeenNthCalledWith(
      1,
      "/app/api/v1/torrents/15/cluster",
      expect.objectContaining({ method: "GET" }),
    );

    const relocate = await http.relocateTorrentCluster(15, {
      dest: "/media/tv",
      force_cross_volume_copy: false,
    });
    expect(relocate.same_volume_linked).toBe(1);
    expect(fetchMock).toHaveBeenNthCalledWith(
      2,
      "/app/api/v1/torrents/15/cluster/relocate",
      expect.objectContaining({ method: "POST" }),
    );

    await expect(http.removeTorrent(15, true)).rejects.toMatchObject({
      status: 409,
      code: "linked_cluster_conflict",
      siblings: clusterView.linked_siblings,
    });

    const delResp = await http.removeTorrent(15, true, "unlink_torrent_only");
    expect(delResp.delete_mode).toBe("unlink_torrent_only");
    expect(fetchMock).toHaveBeenNthCalledWith(
      4,
      "/app/api/v1/torrents/15?delete_files=true&delete_mode=unlink_torrent_only",
      expect.objectContaining({ method: "DELETE" }),
    );

    const reqSpy = vi
      .fn()
      .mockResolvedValueOnce({ status: 200, data: clusterView })
      .mockResolvedValueOnce({
        status: 200,
        data: { id: 15, removed: true, rid: 12, delete_mode: "delete_entire_cluster" },
      });
    const bridge: BtDesktopBridge = {
      request: reqSpy,
      subscribeDeltaSync: vi.fn().mockReturnValue(() => undefined),
    };
    const ipc = new DesktopBridgeControlTransport(bridge);
    await ipc.getTorrentCluster(15);
    expect(reqSpy).toHaveBeenNthCalledWith(1, {
      method: "GET",
      path: "/api/v1/torrents/15/cluster",
    });
    await ipc.removeTorrent(15, true, "delete_entire_cluster");
    expect(reqSpy).toHaveBeenNthCalledWith(2, {
      method: "DELETE",
      path: "/api/v1/torrents/15",
      query: { delete_files: true, delete_mode: "delete_entire_cluster" },
    });
    fireEvent.click(document.body);
  });
});
