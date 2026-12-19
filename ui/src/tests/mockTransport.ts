import { vi } from "vitest";
import { sanitizeStreamUrl } from "../security/urlSafety";
import { ApiTransportError, type ControlTransport, type TransportMode, type TransportSessionContext, type WsConnectionState } from "../transport/ControlTransport";
import type {
  AddTorrentRequest,
  AddTorrentResponse,
  AdminNetworkUpdateResponse,
  AdminSecretsResponse,
  AutomationSchedulePatch,
  AutomationScheduleResponse,
  ClusterDeleteMode,
  ClusterRelocateRequest,
  ClusterRelocateResponse,
  CreatePairQrRequest,
  DebugLogStatusResponse,
  DeltaSyncPacket,
  DiagnosticsBundle,
  FileInspectResponse,
  HealthResponse,
  IssuedCredential,
  LifecycleConfig,
  LifecycleStatusSnapshot,
  LocalScanResponse,
  LoginRequest,
  MigrationExecutionReport,
  MigrationPlanSummary,
  MigrationScanOptions,
  MigrationSourceKind,
  MintTokenRequest,
  OrphanScanReport,
  OrphanScanRequest,
  OrphanSweepReport,
  OrphanSweepRequest,
  PaginatedTorrentsResponse,
  PairExchangeRequest,
  PrivacyHealthView,
  QrPairingTicket,
  RbacScope,
  RemoveTorrentResponse,
  SandboxDiagnosticsView,
  SelectFilesRequest,
  StatusResponse,
  TokenMetadata,
  TorrentClusterView,
  TorrentFilesResponse,
  TorrentListQuery,
  TorrentOptionsRequest,
  TorrentTrackersResponse,
  TorrentView,
  TrackerBatchEditReport,
  TrackerBatchEditRequest,
  TrackerPoliciesPutRequest,
  TrackerPoliciesResponse,
  TrackerSummaryResponse,
  UpdateConfigPatch,
  UpdateDownloadReport,
  UpdateDownloadRequest,
  UpdateStatusSnapshot,
} from "../types/api";
import type { AppSettings } from "../types/settings";

const MOCK_HTTPS_SCHEME = ["https", "://"].join("");
const DEFAULT_MOCK_MANIFEST_URL = `${MOCK_HTTPS_SCHEME}releases.example/diskrete/release-manifest.json`;

export interface MockTransportOptions {
  mode?: TransportMode;
  scope?: RbacScope;
  authenticated?: boolean;
  defaultSavePath?: string;
  approvedSaveRoots?: string[];
  allowStandardRemoteDeleteFiles?: boolean;
  torrents?: TorrentView[];
  filesByTorrent?: Record<number, TorrentFilesResponse>;
  inspectByFile?: Record<string, FileInspectResponse>;
  scanByFile?: Record<string, LocalScanResponse>;
  statusCertSpki?: string;
  liveCompartmentPolicy?: string;
  compartmentReady?: boolean;
  restartRequired?: boolean;
  privacyHealth?: Partial<PrivacyHealthView>;
  sandboxTiers?: SandboxDiagnosticsView | null;
  pickDirectoryResult?: string | null;
  enableRemoveApprovedSaveRoot?: boolean;
  enableDesktopMigration?: boolean;
  pickImportSourceResult?: string | null;
  migrationPreviewResult?: MigrationPlanSummary;
  migrationExecuteResult?: MigrationExecutionReport;
  lifecycleSnapshot?: LifecycleStatusSnapshot;
  orphanScanReport?: OrphanScanReport;
  orphanSweepReport?: OrphanSweepReport;
  clustersByTorrent?: Record<number, TorrentClusterView>;
  relocateClusterResult?: ClusterRelocateResponse;
  updateSnapshot?: UpdateStatusSnapshot;
  checkUpdatesResult?: UpdateStatusSnapshot;
  downloadUpdateResult?: UpdateDownloadReport;
}

export class MockControlTransport implements ControlTransport {
  readonly mode: TransportMode;
  private ctx: TransportSessionContext;
  private listeners = new Set<(pkt: DeltaSyncPacket) => void>();
  private stateListeners = new Set<(st: WsConnectionState) => void>();
  private filesMap: Record<number, TorrentFilesResponse>;
  private inspectMap: Record<string, FileInspectResponse>;
  private scanMap: Record<string, LocalScanResponse>;
  private torrentsList: TorrentView[];
  private clustersMap: Record<number, TorrentClusterView>;
  private relocateClusterOverride?: ClusterRelocateResponse;
  private certSpki: string;
  private liveCompartmentPolicy: string;
  private compartmentReady: boolean;
  private restartRequired: boolean;
  private privacyHealthOverride?: Partial<PrivacyHealthView>;
  private sandboxTiers: SandboxDiagnosticsView | null;

  readonly pairSpy = vi.fn<ControlTransport["pair"]>();
  readonly loginSpy = vi.fn<ControlTransport["login"]>();
  readonly logoutSpy = vi.fn<() => Promise<void>>();
  readonly createPairQrSpy = vi.fn<ControlTransport["createPairQr"]>();
  readonly listTokensSpy = vi.fn<ControlTransport["listTokens"]>();
  readonly mintTokenSpy = vi.fn<ControlTransport["mintToken"]>();
  readonly revokeTokenSpy = vi.fn<ControlTransport["revokeToken"]>();
  readonly getStatusSpy = vi.fn<ControlTransport["getStatus"]>();
  readonly listTorrentsSpy = vi.fn<ControlTransport["listTorrents"]>();
  readonly addTorrentSpy = vi.fn<ControlTransport["addTorrent"]>();
  readonly getTorrentFilesSpy = vi.fn<ControlTransport["getTorrentFiles"]>();
  readonly getTorrentClusterSpy = vi.fn<(id: number) => void>();
  readonly relocateTorrentClusterSpy = vi.fn<(id: number, req: ClusterRelocateRequest) => void>();
  readonly inspectTorrentFileSpy = vi.fn<(id: number, fileIndex: number) => void>();
  readonly scanTorrentFileSpy = vi.fn<(id: number, fileIndex: number) => void>();
  readonly pauseTorrentSpy = vi.fn<ControlTransport["pauseTorrent"]>();
  readonly resumeTorrentSpy = vi.fn<ControlTransport["resumeTorrent"]>();
  readonly recheckTorrentSpy = vi.fn<ControlTransport["recheckTorrent"]>();
  readonly setTorrentOptionsSpy = vi.fn<ControlTransport["setTorrentOptions"]>();
  readonly selectTorrentFilesSpy = vi.fn<(id: number, req: SelectFilesRequest) => void>();
  readonly releaseTorrentQuarantineSpy = vi.fn<(id: number) => void>();
  readonly removeTorrentSpy = vi.fn<ControlTransport["removeTorrent"]>();
  readonly updateAdminNetworkSpy = vi.fn<ControlTransport["updateAdminNetwork"]>();
  readonly updateAdminHooksSpy = vi.fn<ControlTransport["updateAdminHooks"]>();
  readonly getAutomationScheduleSpy = vi.fn<() => void>();
  readonly updateAutomationScheduleSpy = vi.fn<(patch: AutomationSchedulePatch) => void>();
  readonly getLifecycleStatusSpy = vi.fn<() => void>();
  readonly updateLifecycleConfigSpy = vi.fn<(config: LifecycleConfig) => void>();
  readonly scanOrphansSpy = vi.fn<(req?: OrphanScanRequest) => void>();
  readonly sweepOrphansSpy = vi.fn<(req: OrphanSweepRequest) => void>();
  readonly getDiagnosticsSpy = vi.fn<() => void>();
  readonly getDebugLogsSpy = vi.fn<(limit?: number) => void>();
  readonly setDebugModeSpy = vi.fn<(enabled: boolean) => void>();
  readonly clearDebugLogsSpy = vi.fn<() => void>();
  public debugModeEnabled = false;
  public debugLogLines: string[] = [
    "1700000001000 [core] transfer tick id=1 state=downloading progress=12/100 left=880000B dl=524288B/s ul=65536B/s peers=4(unchoked=3 interested=4 choking=1 seeds=2 enc=4) table=18 inflight=12/48 partials=2(32768B/16777216B) write_retry=0 hash_stalled=0 metadata=true",
  ];
  readonly getUpdateStatusSpy = vi.fn<() => void>();
  readonly updateUpdateConfigSpy = vi.fn<(patch: UpdateConfigPatch) => void>();
  readonly checkForUpdatesSpy = vi.fn<() => void>();
  readonly downloadUpdateSpy = vi.fn<(req: UpdateDownloadRequest) => void>();
  readonly getAdminSecretsSpy = vi.fn<ControlTransport["getAdminSecrets"]>();
  private lifecycleState: LifecycleStatusSnapshot;
  private updateState: UpdateStatusSnapshot;
  private checkUpdatesOverride?: UpdateStatusSnapshot;
  private downloadUpdateOverride?: UpdateDownloadReport;
  private orphanScanResult: OrphanScanReport;
  private orphanSweepResult: OrphanSweepReport;
  private scheduleState: AutomationScheduleResponse = {
    enabled: false,
    manual_override: null,
    normal_limits: { download_kib_s: 0, upload_kib_s: 0 },
    alt_limits: { download_kib_s: 512, upload_kib_s: 128 },
    hour_grid_utc: Array.from({ length: 168 }, () => false),
    alt_active_now: false,
    effective_limits: { download_kib_s: 0, upload_kib_s: 0 },
  };
  readonly shutdownDaemonSpy = vi.fn<ControlTransport["shutdownDaemon"]>();
  readonly pickImportSourceSpy = vi.fn<(sourceKind: MigrationSourceKind) => void>();
  readonly previewMigrationSpy = vi.fn<
    (sourceDir: string, options: MigrationScanOptions) => void
  >();
  readonly executeMigrationSpy = vi.fn<
    (sourceDir: string, options: MigrationScanOptions, authorizeRoots: boolean) => void
  >();
  readonly removeApprovedSaveRootSpy = vi.fn<(path: string) => void>();
  pickDirectory?: () => Promise<string | null>;
  removeApprovedSaveRoot?: (path: string) => Promise<string[] | null>;
  pickImportSource?: (sourceKind: MigrationSourceKind) => Promise<string | null>;
  previewMigration?: (
    sourceDir: string,
    options: MigrationScanOptions,
  ) => Promise<MigrationPlanSummary>;
  executeMigration?: (
    sourceDir: string,
    options: MigrationScanOptions,
    authorizeRoots: boolean,
  ) => Promise<MigrationExecutionReport>;

  constructor(opts: MockTransportOptions = {}) {
    this.mode = opts.mode ?? "https";
    this.ctx = {
      mode: this.mode,
      authenticated: opts.authenticated ?? true,
      scope: opts.scope ?? "Admin",
      isLocalIpc: this.mode === "ipc",
      basePath: "",
      approvedSaveRoots: opts.approvedSaveRoots ?? ["/downloads", "/media/movies"],
      allowStandardRemoteDeleteFiles: opts.allowStandardRemoteDeleteFiles ?? false,
    };
    this.torrentsList = opts.torrents ?? [];
    this.filesMap = opts.filesByTorrent ?? {};
    this.clustersMap = opts.clustersByTorrent ?? {};
    this.relocateClusterOverride = opts.relocateClusterResult;
    this.inspectMap = opts.inspectByFile ?? {};
    this.scanMap = opts.scanByFile ?? {};
    this.certSpki = opts.statusCertSpki ?? "a".repeat(64);
    this.liveCompartmentPolicy = opts.liveCompartmentPolicy ?? "vpn_interface";
    this.compartmentReady = opts.compartmentReady ?? true;
    this.restartRequired = opts.restartRequired ?? false;
    this.privacyHealthOverride = opts.privacyHealth;
    this.sandboxTiers = opts.sandboxTiers ?? null;
    this.lifecycleState = opts.lifecycleSnapshot
      ? {
          config: { ...opts.lifecycleSnapshot.config },
          paused_for_low_space: opts.lifecycleSnapshot.paused_for_low_space.map((r) => ({ ...r })),
          tagged_unregistered: { ...opts.lifecycleSnapshot.tagged_unregistered },
        }
      : {
          config: {
            enabled: false,
            min_free_bytes: null,
            resume_free_bytes: null,
            unregistered_tag: null,
            unregistered_grace_secs: 300,
          },
          paused_for_low_space: [],
          tagged_unregistered: {},
        };
    this.orphanScanResult = opts.orphanScanReport ?? {
      entries: [],
      total_bytes: 0,
      scanned_entries: 0,
      skipped_symlinks: 0,
      refused_symlinks: [],
      truncated: false,
      confirmation_token: "a".repeat(64),
    };
    this.orphanSweepResult = opts.orphanSweepReport ?? {
      mode: "move_to_quarantine",
      swept_count: 0,
      reclaimed_bytes: 0,
      quarantined_paths: [],
      failed: [],
    };
    this.updateState = opts.updateSnapshot
      ? structuredClone(opts.updateSnapshot)
      : {
          current_version: "0.4.0",
          target_triple: "x86_64-pc-windows-msvc",
          install_method: "standalone",
          package_manager_hint: null,
          pinned_key_configured: true,
          config: {
            auto_check_enabled: false,
            check_interval_hours: 24,
            manifest_url: null,
          },
          effective_manifest_url: DEFAULT_MOCK_MANIFEST_URL,
          compartment_mode: this.liveCompartmentPolicy,
          compartment_ready: this.compartmentReady,
          min_seq: null,
          last_checked_unix_secs: null,
          last_error: null,
          candidate: null,
          downloaded: null,
        };
    this.checkUpdatesOverride = opts.checkUpdatesResult
      ? structuredClone(opts.checkUpdatesResult)
      : undefined;
    this.downloadUpdateOverride = opts.downloadUpdateResult
      ? structuredClone(opts.downloadUpdateResult)
      : undefined;
    if (opts.pickDirectoryResult !== undefined) {
      const picked = opts.pickDirectoryResult;
      this.pickDirectory = vi.fn(async () => {
        if (picked && !this.ctx.approvedSaveRoots.includes(picked)) {
          this.ctx = {
            ...this.ctx,
            approvedSaveRoots: [...this.ctx.approvedSaveRoots, picked],
          };
        }
        return picked;
      });
    }
    if (opts.enableRemoveApprovedSaveRoot) {
      this.removeApprovedSaveRoot = vi.fn(async (targetPath: string) => {
        this.removeApprovedSaveRootSpy(targetPath);
        const remaining = this.ctx.approvedSaveRoots.filter((r) => r !== targetPath);
        if (remaining.length === 0) {
          return null;
        }
        this.ctx = {
          ...this.ctx,
          approvedSaveRoots: remaining,
        };
        return [...remaining];
      });
    }
    if (
      opts.enableDesktopMigration ||
      opts.pickImportSourceResult !== undefined ||
      opts.migrationPreviewResult !== undefined ||
      opts.migrationExecuteResult !== undefined
    ) {
      const pickedSource = opts.pickImportSourceResult ?? "/mock/qBittorrent";
      const previewResult = opts.migrationPreviewResult ?? {
        detected_kind: "qbittorrent",
        source_dir: pickedSource,
        total_found: 0,
        ready_count: 0,
        missing_path_count: 0,
        already_exists_count: 0,
        error_count: 0,
        private_count: 0,
        unique_save_roots: [],
        categories: [],
        items: [],
        truncated: false,
      };
      const executeResult = opts.migrationExecuteResult ?? {
        detected_kind: previewResult.detected_kind,
        total_scanned: previewResult.total_found,
        imported_count: previewResult.ready_count,
        paused_missing_count: 0,
        skipped_duplicates: previewResult.already_exists_count,
        skipped_errors: previewResult.error_count,
        categories_merged: previewResult.categories.length,
        approved_roots_added: 0,
        total_lazy_verify_pieces: 0,
        warnings: [],
        errors: [],
      };
      this.pickImportSource = async (kind) => {
        this.pickImportSourceSpy(kind);
        return pickedSource;
      };
      this.previewMigration = async (sourceDir, options) => {
        this.previewMigrationSpy(sourceDir, options);
        return previewResult;
      };
      this.executeMigration = async (sourceDir, options, authorizeRoots) => {
        this.executeMigrationSpy(sourceDir, options, authorizeRoots);
        return executeResult;
      };
    }
  }

  getSessionContext(): TransportSessionContext {
    return { ...this.ctx };
  }

  setCredentials(cred: IssuedCredential | { bearerToken: string; scope: RbacScope }): void {
    this.ctx = {
      ...this.ctx,
      authenticated: true,
      scope: cred.scope,
      tokenId: "token_id" in cred ? cred.token_id : undefined,
      expiresAtMs: "expires_at_ms" in cred ? (cred.expires_at_ms ?? null) : undefined,
    };
  }

  clearCredentials(): void {
    this.ctx = {
      ...this.ctx,
      authenticated: false,
      scope: "ReadOnly",
    };
  }

  emitDeltaPacket(packet: DeltaSyncPacket): void {
    for (const cb of this.listeners) {
      cb(packet);
    }
  }

  async health(): Promise<HealthResponse> {
    return { status: "ok", rid: 1 };
  }

  async pair(req: PairExchangeRequest, explicitEndpointUrl?: string): Promise<IssuedCredential> {
    this.pairSpy(req, explicitEndpointUrl);
    const cred: IssuedCredential = {
      token_id: "tok_pair_1",
      raw_token: "secret-paired-token",
      cookie_value: "",
      scope: "StandardRemote",
      expires_at_ms: null,
    };
    this.setCredentials(cred);
    return cred;
  }

  async login(req: LoginRequest): Promise<IssuedCredential> {
    this.loginSpy(req);
    const cred: IssuedCredential = {
      token_id: "tok_login_1",
      raw_token: "secret-login-token",
      cookie_value: "",
      scope: "Admin",
      expires_at_ms: null,
    };
    this.setCredentials(cred);
    return cred;
  }

  async logout(): Promise<void> {
    await this.logoutSpy();
    this.clearCredentials();
  }

  async createPairQr(req?: CreatePairQrRequest): Promise<QrPairingTicket> {
    this.createPairQrSpy(req);
    const scope = req?.scope ?? "StandardRemote";
    return {
      ticket_id: "ticket_123",
      code: "OneTimeCodeABC",
      scope,
      expires_at_ms: Date.now() + 120_000,
      pairing_url: `https://192.168.1.50:8443/pair?fp=${this.certSpki}#OneTimeCodeABC`,
    };
  }

  async listTokens(): Promise<TokenMetadata[]> {
    this.listTokensSpy();
    return [];
  }

  async mintToken(req: MintTokenRequest): Promise<IssuedCredential> {
    this.mintTokenSpy(req);
    return {
      token_id: "minted_1",
      raw_token: "raw_minted_secret",
      cookie_value: "",
      scope: req.scope,
      expires_at_ms: null,
    };
  }

  async revokeToken(tokenId: string): Promise<{ revoked: string }> {
    this.revokeTokenSpy(tokenId);
    return { revoked: tokenId };
  }

  async getStatus(): Promise<StatusResponse> {
    this.getStatusSpy();
    return {
      stats: {
        rid: 1,
        total_torrents: this.torrentsList.length,
        active_torrents: this.torrentsList.filter((t) => !t.paused).length,
        paused_torrents: this.torrentsList.filter((t) => t.paused).length,
        seeding_torrents: this.torrentsList.filter((t) => t.is_seeding).length,
        connected_peers: 0,
        total_uploaded: 0,
        total_downloaded: 0,
      },
      client_ip: "10.8.0.2",
      lan_https_authority: "192.168.1.50:8443",
      cert_spki_sha256: this.certSpki,
      compartment_policy: this.liveCompartmentPolicy,
      compartment_ready: this.compartmentReady,
      restart_required: this.restartRequired,
      sandbox_tiers: this.sandboxTiers,
      privacy_health: {
        compartment_mode: this.liveCompartmentPolicy,
        compartment_ready: this.compartmentReady,
        bound_interface: this.liveCompartmentPolicy === "vpn_interface" ? "wg-vpn0" : null,
        dns_policy: "interface_dns_only",
        ipv6_leak_risk: false,
        encrypted_peers: 0,
        total_peers: 0,
        mse_fallback_peers: 0,
        blocked_internal_peers: 0,
        vpn_nat_pmp_enabled: false,
        mapped_external_port: null,
        ...this.privacyHealthOverride,
      },
    };
  }

  async listTorrents(query: TorrentListQuery): Promise<PaginatedTorrentsResponse> {
    this.listTorrentsSpy(query);
    const offset = query.offset ?? 0;
    const limit = query.limit ?? 50;
    return {
      rid: 1,
      total_torrents: this.torrentsList.length,
      total_matching: this.torrentsList.length,
      offset,
      limit,
      items: this.torrentsList.slice(offset, offset + limit),
    };
  }

  async addTorrent(req: AddTorrentRequest): Promise<AddTorrentResponse> {
    this.addTorrentSpy(req);
    return { id: 999, rid: 2 };
  }

  async getTorrent(id: number): Promise<TorrentView> {
    const found = this.torrentsList.find((t) => t.id === id);
    if (!found) {
      throw new Error(`Unknown torrent ${id}`);
    }
    return found;
  }

  async getTorrentFiles(id: number): Promise<TorrentFilesResponse> {
    this.getTorrentFilesSpy(id);
    return (
      this.filesMap[id] ?? {
        id,
        name: `Torrent ${id}`,
        total_size: 1024,
        piece_length: 16384,
        num_pieces: 1,
        sequential: false,
        metadata_known: true,
        header_pieces: [0],
        files: [],
      }
    );
  }

  async getTorrentCluster(id: number): Promise<TorrentClusterView> {
    this.getTorrentClusterSpy(id);
    const found = this.clustersMap[id];
    if (found) {
      return {
        ...found,
        linked_siblings: found.linked_siblings.map((s) => ({ ...s })),
        shared_files: found.shared_files.map((f) => ({
          ...f,
          sibling_torrent_ids: [...f.sibling_torrent_ids],
        })),
      };
    }
    return {
      torrent_id: id,
      linked_siblings: [],
      shared_files: [],
      total_shared_bytes: 0,
      has_same_path_overlap: false,
      device_id: null,
    };
  }

  async relocateTorrentCluster(
    id: number,
    req: ClusterRelocateRequest,
  ): Promise<ClusterRelocateResponse> {
    this.relocateTorrentClusterSpy(id, req);
    if (this.relocateClusterOverride) {
      return {
        ...this.relocateClusterOverride,
        moved_members: this.relocateClusterOverride.moved_members.map((m) => ({ ...m })),
      };
    }
    const target = this.torrentsList.find((t) => t.id === id);
    const cluster = this.clustersMap[id];
    const moved_members = [
      {
        torrent_id: id,
        name: target?.name ?? `Torrent ${id}`,
        old_save_path: target?.save_path ?? "/downloads",
        new_save_path: req.dest,
        was_paused: target?.paused ?? false,
      },
      ...(cluster?.linked_siblings.map((sib) => ({
        torrent_id: sib.torrent_id,
        name: sib.name,
        old_save_path: sib.save_path,
        new_save_path: req.dest,
        was_paused: false,
      })) ?? []),
    ];
    return {
      torrent_id: id,
      destination: req.dest,
      moved_members,
      unique_identities: cluster?.shared_files.length ?? 1,
      same_volume_linked: req.force_cross_volume_copy ? 0 : moved_members.length,
      same_volume_renamed: 0,
      cross_volume_copied: req.force_cross_volume_copy ? moved_members.length : 0,
      cross_volume_linked: 0,
      unchanged: 0,
      bytes_copied: req.force_cross_volume_copy ? (cluster?.total_shared_bytes ?? 1024) : 0,
      rid: 5,
    };
  }

  async inspectTorrentFile(id: number, fileIndex: number): Promise<FileInspectResponse> {
    this.inspectTorrentFileSpy(id, fileIndex);
    const key = `${id}:${fileIndex}`;
    return (
      this.inspectMap[key] ?? {
        rel_path: `file_${fileIndex}.bin`,
        exists: true,
        bytes_on_disk: 1024,
        sha256_hex: "0123456789abcdef".repeat(4),
        magic_kind: null,
        magic_mismatch_warning: null,
      }
    );
  }

  async scanTorrentFile(id: number, fileIndex: number): Promise<LocalScanResponse> {
    this.scanTorrentFileSpy(id, fileIndex);
    const key = `${id}:${fileIndex}`;
    return (
      this.scanMap[key] ?? {
        rel_path: `file_${fileIndex}.bin`,
        engine: "Windows Defender",
        bucket: "clean",
        threat_name: null,
        summary: "Windows Defender: No threats found.",
      }
    );
  }

  async pauseTorrent(id: number): Promise<{ id: number; paused: boolean; rid: number }> {
    this.pauseTorrentSpy(id);
    return { id, paused: true, rid: 2 };
  }

  async resumeTorrent(id: number): Promise<{ id: number; paused: boolean; rid: number }> {
    this.resumeTorrentSpy(id);
    return { id, paused: false, rid: 2 };
  }

  async recheckTorrent(id: number): Promise<{ id: number; rechecking: boolean; rid: number }> {
    this.recheckTorrentSpy(id);
    return { id, rechecking: true, rid: 2 };
  }

  async setTorrentOptions(
    id: number,
    opts: TorrentOptionsRequest,
  ): Promise<{ id: number; rid: number }> {
    this.setTorrentOptionsSpy(id, opts);
    return { id, rid: 2 };
  }

  async selectTorrentFiles(
    id: number,
    req: SelectFilesRequest,
  ): Promise<{ id: number; selected: boolean; rid: number }> {
    this.selectTorrentFilesSpy(id, req);
    return { id, selected: true, rid: 3 };
  }

  async releaseTorrentQuarantine(
    id: number,
  ): Promise<{ id: number; released: boolean; rid: number }> {
    this.releaseTorrentQuarantineSpy(id);
    return { id, released: true, rid: 4 };
  }

  async removeTorrent(
    id: number,
    deleteFiles: boolean,
    deleteMode?: ClusterDeleteMode,
  ): Promise<RemoveTorrentResponse> {
    if (deleteMode !== undefined) {
      this.removeTorrentSpy(id, deleteFiles, deleteMode);
    } else {
      this.removeTorrentSpy(id, deleteFiles);
    }
    const cluster = this.clustersMap[id];
    const sibs = cluster?.linked_siblings ?? [];
    if (deleteFiles && !deleteMode && sibs.length > 0) {
      throw new ApiTransportError(409, {
        error: "linked_cluster_conflict",
        code: "linked_cluster_conflict",
        message: `torrent ${id} shares files with ${sibs.length} linked sibling torrent(s); specify delete_mode=unlink_torrent_only or delete_mode=delete_entire_cluster`,
        torrent_id: id,
        siblings: sibs.map((s) => ({ ...s })),
      });
    }
    return {
      id,
      removed: true,
      rid: 2,
      ...(deleteMode
        ? {
            delete_mode: deleteMode,
            removed_ids:
              deleteMode === "delete_entire_cluster" ? [id, ...sibs.map((s) => s.torrent_id)] : [id],
            unlinked_files: 1,
            preserved_shared_paths:
              deleteMode === "unlink_torrent_only" ? (cluster?.shared_files.length ?? 0) : 0,
          }
        : {}),
    };
  }

  async updateAdminNetwork(settings: Partial<AppSettings>): Promise<AdminNetworkUpdateResponse> {
    this.updateAdminNetworkSpy(settings);
    if (
      settings.compartmentMode !== undefined ||
      settings.vpnInterfaceName !== undefined ||
      settings.dnsPolicy !== undefined
    ) {
      this.restartRequired = true;
    }
    return {
      updated: "network",
      applied: false,
      restart_required: true,
      live_compartment: this.liveCompartmentPolicy,
      live_compartment_ready: this.compartmentReady,
    };
  }

  async updateAdminHooks(settings: Partial<AppSettings>): Promise<{ updated: string }> {
    this.updateAdminHooksSpy(settings);
    return { updated: "hooks" };
  }

  async getAutomationSchedule(): Promise<AutomationScheduleResponse> {
    this.getAutomationScheduleSpy();
    return { ...this.scheduleState, hour_grid_utc: [...this.scheduleState.hour_grid_utc] };
  }

  async updateAutomationSchedule(
    patch: AutomationSchedulePatch,
  ): Promise<AutomationScheduleResponse> {
    this.updateAutomationScheduleSpy(patch);
    const cur = { ...this.scheduleState, hour_grid_utc: [...this.scheduleState.hour_grid_utc] };
    if (patch.enabled !== undefined) cur.enabled = patch.enabled;
    if (patch.clear_manual_override) {
      cur.manual_override = null;
    } else if (patch.manual_override !== undefined) {
      cur.manual_override = patch.manual_override;
    } else if (patch.toggle_manual_override) {
      cur.manual_override = !(cur.manual_override ?? cur.alt_active_now);
    }
    if (patch.normal_limits !== undefined) cur.normal_limits = { ...patch.normal_limits };
    if (patch.alt_limits !== undefined) cur.alt_limits = { ...patch.alt_limits };
    if (patch.hour_grid_utc !== undefined && patch.hour_grid_utc.length === 168) {
      cur.hour_grid_utc = [...patch.hour_grid_utc];
    }
    cur.alt_active_now = cur.manual_override ?? false;
    cur.effective_limits = cur.alt_active_now ? cur.alt_limits : cur.normal_limits;
    this.scheduleState = cur;
    return { ...cur, hour_grid_utc: [...cur.hour_grid_utc] };
  }

  async getLifecycleStatus(): Promise<LifecycleStatusSnapshot> {
    this.getLifecycleStatusSpy();
    return {
      config: { ...this.lifecycleState.config },
      paused_for_low_space: this.lifecycleState.paused_for_low_space.map((r) => ({ ...r })),
      tagged_unregistered: { ...this.lifecycleState.tagged_unregistered },
    };
  }

  async updateLifecycleConfig(config: LifecycleConfig): Promise<LifecycleStatusSnapshot> {
    this.updateLifecycleConfigSpy(config);
    const trimmedTag = config.unregistered_tag?.trim() ?? "";
    const normalized: LifecycleConfig = {
      enabled: config.enabled,
      min_free_bytes: config.min_free_bytes ?? null,
      resume_free_bytes: config.resume_free_bytes ?? null,
      unregistered_tag: trimmedTag ? trimmedTag : null,
      unregistered_grace_secs: config.unregistered_grace_secs,
    };
    this.lifecycleState = {
      ...this.lifecycleState,
      config: normalized,
    };
    return this.getLifecycleStatus();
  }

  async scanOrphans(req: OrphanScanRequest = {}): Promise<OrphanScanReport> {
    this.scanOrphansSpy(req);
    return {
      ...this.orphanScanResult,
      entries: this.orphanScanResult.entries.map((e) => ({ ...e })),
      refused_symlinks: [...this.orphanScanResult.refused_symlinks],
    };
  }

  async sweepOrphans(req: OrphanSweepRequest): Promise<OrphanSweepReport> {
    this.sweepOrphansSpy(req);
    return {
      ...this.orphanSweepResult,
      mode: req.mode,
      quarantined_paths: [...this.orphanSweepResult.quarantined_paths],
      failed: this.orphanSweepResult.failed.map((f) => ({ ...f })),
    };
  }

  async getDiagnostics(): Promise<DiagnosticsBundle> {
    this.getDiagnosticsSpy();
    return {
      schema_version: 1,
      client_version: "0.4.0",
      target_os: "windows",
      target_arch: "x86_64",
      generated_unix_secs: 1_700_000_000,
      compartment_policy: this.liveCompartmentPolicy,
      compartment_ready: this.compartmentReady,
      restart_required: this.restartRequired,
      respawn_required: false,
      privacy_health: {
        compartment_mode: this.liveCompartmentPolicy,
        compartment_ready: this.compartmentReady,
        bound_interface: this.liveCompartmentPolicy === "vpn_interface" ? "wg-vpn0" : null,
        dns_policy: "interface_dns_only",
        ipv6_leak_risk: false,
        encrypted_peers: 0,
        total_peers: 0,
        mse_fallback_peers: 0,
        blocked_internal_peers: 0,
        vpn_nat_pmp_enabled: false,
        mapped_external_port: null,
        ...this.privacyHealthOverride,
      },
      sandbox_tiers: this.sandboxTiers,
      stats: {
        rid: 1,
        total_torrents: this.torrentsList.length,
        active_torrents: this.torrentsList.filter((t) => !t.paused).length,
        paused_torrents: this.torrentsList.filter((t) => t.paused).length,
        seeding_torrents: this.torrentsList.filter((t) => t.is_seeding).length,
        connected_peers: 0,
        total_uploaded: 0,
        total_downloaded: 0,
      },
      bandwidth_schedule: {
        enabled: this.scheduleState.enabled,
        alt_active_now: this.scheduleState.alt_active_now,
        manual_override: this.scheduleState.manual_override,
        normal_limits: this.scheduleState.normal_limits,
        alt_limits: this.scheduleState.alt_limits,
        active_minute_count: this.scheduleState.hour_grid_utc.filter(Boolean).length * 60,
      },
      debug_mode_enabled: this.debugModeEnabled,
      recent_log_lines: ["100 [daemon] started policy=vpn_interface"],
      redaction_notice:
        "Passkeys, tokens, tracker URLs, peer IPs, torrent names, and user home directories are omitted or redacted.",
    };
  }

  async getDebugLogs(limit = 200): Promise<DebugLogStatusResponse> {
    this.getDebugLogsSpy(limit);
    const lines = this.debugLogLines.slice(-Math.max(1, limit));
    return {
      enabled: this.debugModeEnabled,
      log_path: "C:/ProgramData/Diskrete/logs/diskrete-debug.log",
      log_dir: "C:/ProgramData/Diskrete/logs",
      file_size_bytes: lines.join("\n").length,
      max_bytes: 16 * 1024 * 1024,
      lines,
      redaction_notice:
        "Passkeys, tokens, URL credentials, cookies, and user home directories are redacted before writing.",
    };
  }

  async setDebugMode(enabled: boolean): Promise<DebugLogStatusResponse> {
    this.setDebugModeSpy(enabled);
    this.debugModeEnabled = enabled;
    const now = Date.now();
    this.debugLogLines.push(
      `${now} [daemon] ${enabled ? "debug mode enabled" : "debug mode disabled"}`,
    );
    return this.getDebugLogs(200);
  }

  async clearDebugLogs(): Promise<DebugLogStatusResponse> {
    this.clearDebugLogsSpy();
    this.debugLogLines = this.debugModeEnabled ? [`${Date.now()} [daemon] debug log cleared`] : [];
    return this.getDebugLogs(200);
  }

  async getUpdateStatus(): Promise<UpdateStatusSnapshot> {
    this.getUpdateStatusSpy();
    return structuredClone(this.updateState);
  }

  async updateUpdateConfig(patch: UpdateConfigPatch): Promise<UpdateStatusSnapshot> {
    this.updateUpdateConfigSpy(patch);
    if (
      this.ctx.scope !== "Admin" &&
      (patch.manifest_url !== undefined || patch.clear_manifest_url === true)
    ) {
      throw new ApiTransportError(403, {
        code: "forbidden_scope",
        error: "Admin scope required to configure custom manifest URL",
        required_scope: "Admin",
      });
    }
    const nextConfig = { ...this.updateState.config };
    if (patch.auto_check_enabled !== undefined) {
      nextConfig.auto_check_enabled = patch.auto_check_enabled;
    }
    if (patch.check_interval_hours !== undefined) {
      nextConfig.check_interval_hours = Math.min(168, Math.max(6, patch.check_interval_hours));
    }
    if (patch.clear_manifest_url) {
      nextConfig.manifest_url = null;
    } else if (patch.manifest_url !== undefined) {
      const trimmed = patch.manifest_url.trim();
      nextConfig.manifest_url = trimmed || null;
    }
    this.updateState = {
      ...this.updateState,
      config: nextConfig,
      effective_manifest_url: nextConfig.manifest_url ?? DEFAULT_MOCK_MANIFEST_URL,
    };
    return this.getUpdateStatus();
  }

  async checkForUpdates(): Promise<UpdateStatusSnapshot> {
    this.checkForUpdatesSpy();
    if (this.checkUpdatesOverride) {
      this.updateState = {
        ...structuredClone(this.checkUpdatesOverride),
        config: { ...this.updateState.config },
        effective_manifest_url: this.updateState.effective_manifest_url,
      };
    } else {
      this.updateState = {
        ...this.updateState,
        last_checked_unix_secs: 1_700_000_000,
        last_error: null,
      };
    }
    return this.getUpdateStatus();
  }

  async downloadUpdate(req: UpdateDownloadRequest = {}): Promise<UpdateDownloadReport> {
    this.downloadUpdateSpy(req);
    const report: UpdateDownloadReport = this.downloadUpdateOverride
      ? structuredClone(this.downloadUpdateOverride)
      : {
          version: this.updateState.candidate?.version ?? "0.5.0",
          tag: this.updateState.candidate?.tag ?? "v0.5.0",
          target: this.updateState.target_triple,
          filename:
            req.artifact_filename ??
            this.updateState.candidate?.recommended_artifact?.filename ??
            "diskrete-0.5.0-x86_64.msi",
          sha256:
            this.updateState.candidate?.recommended_artifact?.sha256 ?? "b".repeat(64),
          size_bytes:
            this.updateState.candidate?.recommended_artifact?.size_bytes ?? 24_500_000,
          downloaded_path: "/state/updates/0.5.0/diskrete-0.5.0-x86_64.msi",
          verified: true,
          already_downloaded: false,
        };
    this.updateState = {
      ...this.updateState,
      downloaded: structuredClone(report),
    };
    return structuredClone(report);
  }

  async getAdminSecrets(): Promise<AdminSecretsResponse> {
    this.getAdminSecretsSpy();
    return { vault: "sealed", entries: [] };
  }

  async shutdownDaemon(): Promise<{ shutting_down: boolean }> {
    this.shutdownDaemonSpy();
    return { shutting_down: true };
  }

  subscribeDeltaSync(
    _sinceRid: number,
    onPacket: (packet: DeltaSyncPacket) => void,
    onStateChange?: (state: WsConnectionState) => void,
  ): () => void {
    this.listeners.add(onPacket);
    if (onStateChange) {
      this.stateListeners.add(onStateChange);
      onStateChange("connected");
    }
    if (this.torrentsList.length > 0) {
      onPacket({
        rid: 1,
        full_update: true,
        removed: [],
        torrents: this.torrentsList,
        server_stats: {
          rid: 1,
          total_torrents: this.torrentsList.length,
          active_torrents: this.torrentsList.filter((t) => !t.paused).length,
          paused_torrents: this.torrentsList.filter((t) => t.paused).length,
          seeding_torrents: this.torrentsList.filter((t) => t.is_seeding).length,
          connected_peers: 0,
          total_uploaded: 0,
          total_downloaded: 0,
        },
      });
    }
    return () => {
      this.listeners.delete(onPacket);
      if (onStateChange) {
        this.stateListeners.delete(onStateChange);
      }
    };
  }

  resolveStreamUrl(rawStreamUrl: string, _torrentId: number, _fileIndex: number): string | null {
    return sanitizeStreamUrl(rawStreamUrl);
  }

  getTorrentTrackers = vi.fn(async (id: number): Promise<TorrentTrackersResponse> => ({
    torrent_id: id,
    primary_domain: null,
    has_unregistered_tracker: false,
    trackers: [],
  }));

  getTrackerSummary = vi.fn(async (): Promise<TrackerSummaryResponse> => ({
    domains: [],
  }));

  batchEditTrackers = vi.fn(async (req: TrackerBatchEditRequest): Promise<TrackerBatchEditReport> => ({
    dry_run: Boolean(req.dry_run),
    matched_torrents: 0,
    updated_torrents: 0,
    unchanged_torrents: 0,
    skipped_errors: 0,
    changes: [],
  }));

  getTrackerPolicies = vi.fn(async (): Promise<TrackerPoliciesResponse> => ({
    policies: [],
    applied_torrents: 0,
  }));

  setTrackerPolicies = vi.fn(async (req: TrackerPoliciesPutRequest): Promise<TrackerPoliciesResponse> => ({
    policies: req.policies,
    applied_torrents: 0,
  }));
}

export function makeSyntheticTorrent(id: number, overrides: Partial<TorrentView> = {}): TorrentView {
  const hashSuffix = id.toString(16).padStart(8, "0");
  return {
    id,
    generation: 1,
    name: `Linux-Distro-${id}.iso`,
    info_hash_v1: `${hashSuffix}${"a".repeat(32)}`,
    info_hash_v2: null,
    save_path: "/downloads",
    ui_state: id % 5 === 0 ? "seeding" : "downloading",
    is_private: id % 7 === 0,
    paused: false,
    metadata_known: true,
    is_finished: id % 5 === 0,
    is_seeding: id % 5 === 0,
    progress_ppm: (id * 7919) % 1_000_000,
    num_pieces: 1000,
    num_have: ((id * 7919) % 1000),
    num_flushed: ((id * 7919) % 1000),
    total_size: 1_048_576 * ((id % 20) + 1),
    left_bytes: 524_288,
    uploaded_delta: id * 1024,
    downloaded_delta: id * 2048,
    connected_peers: (id % 12) + 1,
    known_peers: 40,
    banned_peers: 0,
    ...overrides,
  };
}
