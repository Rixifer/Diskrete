import type { RbacScope } from "../types/api";

export interface RbacCapabilities {
  canReadStatus: boolean;
  canReadFilesOrStream: boolean;
  canInspectCluster: boolean;
  canAddTorrent: boolean;
  canCreateTorrent: boolean;
  canControlTorrents: boolean;
  canModifyTorrentOptions: boolean;
  canRemoveTorrent: boolean;
  canDeleteFiles: boolean;
  canUseCustomSavePath: boolean;
  canManageAdminSettings: boolean;
  canManageTrackers: boolean;
  canManageAutomation: boolean;
  canManageLifecycle: boolean;
  canManageUpdates: boolean;
  canConfigureUpdateSource: boolean;
  canManageTokensAndQr: boolean;
  canShutdownDaemon: boolean;
}

/**
 * Mirrors `crates/bt-api/src/auth.rs::check_rbac_scope` and
 * `crates/bt-api/src/security.rs::validate_save_path`.
 */
export function getRbacCapabilities(
  scope: RbacScope,
  allowStandardRemoteDeleteFiles = false,
): RbacCapabilities {
  switch (scope) {
    case "Admin":
      return {
        canReadStatus: true,
        canReadFilesOrStream: true,
        canInspectCluster: true,
        canAddTorrent: true,
        canCreateTorrent: true,
        canControlTorrents: true,
        canModifyTorrentOptions: true,
        canRemoveTorrent: true,
        canDeleteFiles: true,
        canUseCustomSavePath: true,
        canManageAdminSettings: true,
        canManageTrackers: true,
        canManageAutomation: true,
        canManageLifecycle: true,
        canManageUpdates: true,
        canConfigureUpdateSource: true,
        canManageTokensAndQr: true,
        canShutdownDaemon: true,
      };
    case "StandardRemote":
      return {
        canReadStatus: true,
        canReadFilesOrStream: true,
        canInspectCluster: true,
        canAddTorrent: true,
        canCreateTorrent: true,
        canControlTorrents: true,
        canModifyTorrentOptions: true,
        canRemoveTorrent: true,
        canDeleteFiles: allowStandardRemoteDeleteFiles,
        canUseCustomSavePath: false,
        canManageAdminSettings: false,
        canManageTrackers: false,
        canManageAutomation: false,
        canManageLifecycle: false,
        canManageUpdates: false,
        canConfigureUpdateSource: false,
        canManageTokensAndQr: false,
        canShutdownDaemon: false,
      };
    case "StreamOnly":
      return {
        canReadStatus: false,
        canReadFilesOrStream: true,
        canInspectCluster: false,
        canAddTorrent: false,
        canCreateTorrent: false,
        canControlTorrents: false,
        canModifyTorrentOptions: false,
        canRemoveTorrent: false,
        canDeleteFiles: false,
        canUseCustomSavePath: false,
        canManageAdminSettings: false,
        canManageTrackers: false,
        canManageAutomation: false,
        canManageLifecycle: false,
        canManageUpdates: false,
        canConfigureUpdateSource: false,
        canManageTokensAndQr: false,
        canShutdownDaemon: false,
      };
    case "DesktopUi":
      return {
        canReadStatus: true,
        canReadFilesOrStream: true,
        canInspectCluster: true,
        canAddTorrent: true,
        canCreateTorrent: true,
        canControlTorrents: true,
        canModifyTorrentOptions: true,
        canRemoveTorrent: true,
        canDeleteFiles: true,
        canUseCustomSavePath: false,
        canManageAdminSettings: true,
        canManageTrackers: true,
        canManageAutomation: true,
        canManageLifecycle: true,
        canManageUpdates: true,
        canConfigureUpdateSource: false,
        canManageTokensAndQr: false,
        canShutdownDaemon: false,
      };
    case "ArrAutomation":
      return {
        canReadStatus: true,
        canReadFilesOrStream: false,
        canInspectCluster: true,
        canAddTorrent: true,
        canCreateTorrent: false,
        canControlTorrents: true,
        canModifyTorrentOptions: true,
        canRemoveTorrent: true,
        canDeleteFiles: true,
        canUseCustomSavePath: false,
        canManageAdminSettings: false,
        canManageTrackers: false,
        canManageAutomation: false,
        canManageLifecycle: false,
        canManageUpdates: false,
        canConfigureUpdateSource: false,
        canManageTokensAndQr: false,
        canShutdownDaemon: false,
      };
    case "ReadOnly":
      return {
        canReadStatus: true,
        canReadFilesOrStream: false,
        canInspectCluster: false,
        canAddTorrent: false,
        canCreateTorrent: false,
        canControlTorrents: false,
        canModifyTorrentOptions: false,
        canRemoveTorrent: false,
        canDeleteFiles: false,
        canUseCustomSavePath: false,
        canManageAdminSettings: false,
        canManageTrackers: false,
        canManageAutomation: false,
        canManageLifecycle: false,
        canManageUpdates: false,
        canConfigureUpdateSource: false,
        canManageTokensAndQr: false,
        canShutdownDaemon: false,
      };
  }
}
