import { sanitizeStreamUrl } from "../security/urlSafety";
import type {
  AddTorrentRequest,
  AddTorrentResponse,
  AdminNetworkResponse,
  AdminNetworkUpdateResponse,
  AdminSecretsResponse,
  AutomationSchedulePatch,
  AutomationScheduleResponse,
  ClusterDeleteMode,
  ClusterRelocateRequest,
  ClusterRelocateResponse,
  CreatePairQrRequest,
  CreateTorrentRequest,
  CreateTorrentResponse,
  DebugLogStatusResponse,
  DeltaSyncPacket,
  DiagnosticsBundle,
  ErrorEnvelope,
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
  QrPairingTicket,
  RbacScope,
  RemoveTorrentResponse,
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
import type { AppSettings, LeakSelfTestReport } from "../types/settings";
import {
  ApiTransportError,
  type BtDesktopBridge,
  type ControlTransport,
  type DesktopBridgeRequest,
  type TransportSessionContext,
  type WsConnectionState,
} from "./ControlTransport";

/**
 * Transport adapter backing Tauri v2 desktop embeds via `window.__BT_DESKTOP_BRIDGE__`.
 * Routes all control-plane calls over OS-authenticated `0600` UDS / Named Pipe Local IPC.
 */
export class DesktopBridgeControlTransport implements ControlTransport {
  readonly mode = "ipc" as const;
  private readonly bridge: BtDesktopBridge;
  private sessionCtx: TransportSessionContext;

  constructor(bridge: BtDesktopBridge) {
    this.bridge = bridge;
    this.sessionCtx = {
      mode: "ipc",
      authenticated: true,
      scope: "Admin",
      isLocalIpc: true,
      basePath: "",
      approvedSaveRoots: ["/downloads"],
      allowStandardRemoteDeleteFiles: true,
    };
  }

  async initEnvironment(): Promise<TransportSessionContext> {
    if (this.bridge.getEnvironment) {
      const env = await this.bridge.getEnvironment();
      this.sessionCtx = {
        ...this.sessionCtx,
        scope: env.scope,
        isLocalIpc: env.isLocalIpc,
        basePath: env.basePath ?? "",
        approvedSaveRoots: env.approvedSaveRoots ?? this.sessionCtx.approvedSaveRoots,
        allowStandardRemoteDeleteFiles:
          env.allowStandardRemoteDeleteFiles ?? this.sessionCtx.allowStandardRemoteDeleteFiles,
        canApplyInPlaceUpdate:
          env.canApplyInPlaceUpdate ?? this.sessionCtx.canApplyInPlaceUpdate,
      };
    }
    return this.getSessionContext();
  }

  getSessionContext(): TransportSessionContext {
    return { ...this.sessionCtx };
  }

  setCredentials(cred: IssuedCredential | { bearerToken: string; scope: RbacScope }): void {
    this.sessionCtx = {
      ...this.sessionCtx,
      authenticated: true,
      scope: cred.scope,
    };
  }

  clearCredentials(): void {
    this.sessionCtx = {
      ...this.sessionCtx,
      authenticated: false,
    };
  }

  private async call<T>(req: DesktopBridgeRequest): Promise<T> {
    const resp = await this.bridge.request<T>(req);
    if (resp.status >= 400 || resp.error) {
      const dataEnv =
        resp.data && typeof resp.data === "object" ? (resp.data as Partial<ErrorEnvelope>) : {};
      throw new ApiTransportError(resp.status, { ...dataEnv, ...resp.error });
    }
    return resp.data;
  }

  health(): Promise<HealthResponse> {
    return this.call({ method: "GET", path: "/api/v1/health" });
  }

  pair(req: PairExchangeRequest): Promise<IssuedCredential> {
    return this.call({ method: "POST", path: "/pair", body: req });
  }

  login(req: LoginRequest): Promise<IssuedCredential> {
    return this.call({ method: "POST", path: "/api/v1/auth/login", body: req });
  }

  createPairQr(req: CreatePairQrRequest = {}): Promise<QrPairingTicket> {
    return this.call({ method: "POST", path: "/api/v1/auth/pair-qr", body: req });
  }

  listTokens(): Promise<TokenMetadata[]> {
    return this.call({ method: "GET", path: "/api/v1/auth/tokens" });
  }

  mintToken(req: MintTokenRequest): Promise<IssuedCredential> {
    return this.call({ method: "POST", path: "/api/v1/auth/tokens", body: req });
  }

  revokeToken(tokenId: string): Promise<{ revoked: string }> {
    return this.call({
      method: "DELETE",
      path: `/api/v1/auth/tokens/${encodeURIComponent(tokenId)}`,
    });
  }

  getStatus(): Promise<StatusResponse> {
    return this.call({ method: "GET", path: "/api/v1/status" });
  }

  listTorrents(query: TorrentListQuery): Promise<PaginatedTorrentsResponse> {
    return this.call({
      method: "GET",
      path: "/api/v1/torrents",
      query: {
        filter: query.filter,
        search: query.search,
        tracker_domain: query.tracker_domain,
        sort: query.sort,
        desc: query.desc,
        offset: query.offset,
        limit: query.limit,
      },
    });
  }

  addTorrent(req: AddTorrentRequest): Promise<AddTorrentResponse> {
    return this.call({ method: "POST", path: "/api/v1/torrents", body: req });
  }

  createTorrent(req: CreateTorrentRequest): Promise<CreateTorrentResponse> {
    return this.call({ method: "POST", path: "/api/v1/torrents/create", body: req });
  }

  getTorrent(id: number): Promise<TorrentView> {
    return this.call({ method: "GET", path: `/api/v1/torrents/${id}` });
  }

  getTorrentFiles(id: number): Promise<TorrentFilesResponse> {
    return this.call({ method: "GET", path: `/api/v1/torrents/${id}/files` });
  }

  getTorrentCluster(id: number): Promise<TorrentClusterView> {
    return this.call({ method: "GET", path: `/api/v1/torrents/${id}/cluster` });
  }

  relocateTorrentCluster(
    id: number,
    req: ClusterRelocateRequest,
  ): Promise<ClusterRelocateResponse> {
    return this.call({
      method: "POST",
      path: `/api/v1/torrents/${id}/cluster/relocate`,
      body: req,
    });
  }

  getTorrentTrackers(id: number): Promise<TorrentTrackersResponse> {
    return this.call({ method: "GET", path: `/api/v1/torrents/${id}/trackers` });
  }

  getTrackerSummary(): Promise<TrackerSummaryResponse> {
    return this.call({ method: "GET", path: "/api/v1/trackers/summary" });
  }

  batchEditTrackers(req: TrackerBatchEditRequest): Promise<TrackerBatchEditReport> {
    return this.call({ method: "POST", path: "/api/v1/trackers/batch-edit", body: req });
  }

  getTrackerPolicies(): Promise<TrackerPoliciesResponse> {
    return this.call({ method: "GET", path: "/api/v1/trackers/policies" });
  }

  setTrackerPolicies(req: TrackerPoliciesPutRequest): Promise<TrackerPoliciesResponse> {
    return this.call({ method: "PUT", path: "/api/v1/trackers/policies", body: req });
  }

  inspectTorrentFile(id: number, fileIndex: number): Promise<FileInspectResponse> {
    return this.call({
      method: "POST",
      path: `/api/v1/torrents/${id}/inspect/${fileIndex}`,
      body: {},
    });
  }

  scanTorrentFile(id: number, fileIndex: number): Promise<LocalScanResponse> {
    return this.call({
      method: "POST",
      path: `/api/v1/torrents/${id}/scan/${fileIndex}`,
      body: {},
    });
  }

  pauseTorrent(id: number): Promise<{ id: number; paused: boolean; rid: number }> {
    return this.call({ method: "POST", path: `/api/v1/torrents/${id}/pause`, body: {} });
  }

  resumeTorrent(id: number): Promise<{ id: number; paused: boolean; rid: number }> {
    return this.call({ method: "POST", path: `/api/v1/torrents/${id}/resume`, body: {} });
  }

  recheckTorrent(id: number): Promise<{ id: number; rechecking: boolean; rid: number }> {
    return this.call({ method: "POST", path: `/api/v1/torrents/${id}/recheck`, body: {} });
  }

  setTorrentOptions(
    id: number,
    opts: TorrentOptionsRequest,
  ): Promise<{ id: number; rid: number }> {
    return this.call({ method: "POST", path: `/api/v1/torrents/${id}/options`, body: opts });
  }

  selectTorrentFiles(
    id: number,
    req: SelectFilesRequest,
  ): Promise<{ id: number; selected: boolean; rid: number }> {
    return this.call({
      method: "POST",
      path: `/api/v1/torrents/${id}/files/select`,
      body: req,
    });
  }

  releaseTorrentQuarantine(
    id: number,
  ): Promise<{ id: number; released: boolean; rid: number }> {
    return this.call({
      method: "POST",
      path: `/api/v1/torrents/${id}/quarantine/release`,
      body: {},
    });
  }

  removeTorrent(
    id: number,
    deleteFiles: boolean,
    deleteMode?: ClusterDeleteMode,
  ): Promise<RemoveTorrentResponse> {
    return this.call({
      method: "DELETE",
      path: `/api/v1/torrents/${id}`,
      query: {
        delete_files: deleteFiles,
        ...(deleteFiles && deleteMode ? { delete_mode: deleteMode } : {}),
      },
    });
  }

  getAdminNetwork(): Promise<AdminNetworkResponse> {
    return this.call({ method: "GET", path: "/api/v1/admin/network" });
  }

  updateAdminNetwork(settings: Partial<AppSettings>): Promise<AdminNetworkUpdateResponse> {
    return this.call({ method: "PUT", path: "/api/v1/admin/network", body: settings });
  }

  updateAdminHooks(settings: Partial<AppSettings>): Promise<{ updated: string }> {
    return this.call({ method: "PUT", path: "/api/v1/admin/hooks", body: settings });
  }

  getAutomationSchedule(): Promise<AutomationScheduleResponse> {
    return this.call({ method: "GET", path: "/api/v1/automation/schedule" });
  }

  updateAutomationSchedule(
    patch: AutomationSchedulePatch,
  ): Promise<AutomationScheduleResponse> {
    return this.call({ method: "PUT", path: "/api/v1/automation/schedule", body: patch });
  }

  getLifecycleStatus(): Promise<LifecycleStatusSnapshot> {
    return this.call({ method: "GET", path: "/api/v1/automation/lifecycle" });
  }

  updateLifecycleConfig(config: LifecycleConfig): Promise<LifecycleStatusSnapshot> {
    return this.call({ method: "PUT", path: "/api/v1/automation/lifecycle", body: config });
  }

  scanOrphans(req: OrphanScanRequest = {}): Promise<OrphanScanReport> {
    return this.call({ method: "POST", path: "/api/v1/automation/orphans/scan", body: req });
  }

  sweepOrphans(req: OrphanSweepRequest): Promise<OrphanSweepReport> {
    return this.call({ method: "POST", path: "/api/v1/automation/orphans/sweep", body: req });
  }

  getDiagnostics(): Promise<DiagnosticsBundle> {
    return this.call({ method: "GET", path: "/api/v1/diagnostics" });
  }

  getDebugLogs(limit = 200): Promise<DebugLogStatusResponse> {
    return this.call({
      method: "GET",
      path: "/api/v1/diagnostics/logs",
      query: { limit },
    });
  }

  setDebugMode(enabled: boolean): Promise<DebugLogStatusResponse> {
    return this.call({
      method: "PUT",
      path: "/api/v1/diagnostics/debug-mode",
      body: { enabled },
    });
  }

  clearDebugLogs(): Promise<DebugLogStatusResponse> {
    return this.call({
      method: "POST",
      path: "/api/v1/diagnostics/logs/clear",
      body: {},
    });
  }

  getUpdateStatus(): Promise<UpdateStatusSnapshot> {
    return this.call({ method: "GET", path: "/api/v1/system/updates" });
  }

  updateUpdateConfig(patch: UpdateConfigPatch): Promise<UpdateStatusSnapshot> {
    return this.call({ method: "PUT", path: "/api/v1/system/updates/config", body: patch });
  }

  checkForUpdates(): Promise<UpdateStatusSnapshot> {
    return this.call({ method: "POST", path: "/api/v1/system/updates/check", body: {} });
  }

  downloadUpdate(req: UpdateDownloadRequest = {}): Promise<UpdateDownloadReport> {
    return this.call({ method: "POST", path: "/api/v1/system/updates/download", body: req });
  }

  getAdminSecrets(): Promise<AdminSecretsResponse> {
    return this.call({ method: "GET", path: "/api/v1/admin/secrets" });
  }

  shutdownDaemon(): Promise<{ shutting_down: boolean }> {
    return this.call({ method: "POST", path: "/api/v1/admin/shutdown", body: {} });
  }

  subscribeDeltaSync(
    sinceRid: number,
    onPacket: (packet: DeltaSyncPacket) => void,
    onStateChange?: (state: WsConnectionState) => void,
  ): () => void {
    return this.bridge.subscribeDeltaSync(sinceRid, onPacket, onStateChange);
  }

  resolveStreamUrl(rawStreamUrl: string, torrentId: number, fileIndex: number): string | null {
    const safeRaw = sanitizeStreamUrl(rawStreamUrl);
    if (!safeRaw) return null;
    if (this.bridge.resolveStreamUrl) {
      const canonical = `/api/v1/torrents/${torrentId}/stream/${fileIndex}`;
      const bridged = this.bridge.resolveStreamUrl(torrentId, fileIndex, canonical);
      const expectedOrigin =
        typeof window !== "undefined" && window.location?.protocol === "https:"
          ? window.location.origin
          : undefined;
      return sanitizeStreamUrl(bridged, true, expectedOrigin);
    }
    return `/api/v1/torrents/${torrentId}/stream/${fileIndex}`;
  }

  async pickDirectory(): Promise<string | null> {
    if (!this.bridge.pickDirectory) {
      return null;
    }
    const picked = await this.bridge.pickDirectory();
    if (picked && !this.sessionCtx.approvedSaveRoots.includes(picked)) {
      this.sessionCtx = {
        ...this.sessionCtx,
        approvedSaveRoots: [...this.sessionCtx.approvedSaveRoots, picked],
      };
    }
    return picked;
  }

  async removeApprovedSaveRoot(path: string): Promise<string[] | null> {
    if (!this.bridge.removeApprovedSaveRoot) {
      return null;
    }
    const updated = await this.bridge.removeApprovedSaveRoot(path);
    if (updated) {
      this.sessionCtx = {
        ...this.sessionCtx,
        approvedSaveRoots: [...updated],
      };
    }
    return updated;
  }

  runLeakSelfTest(settings: AppSettings): Promise<LeakSelfTestReport> | never {
    if (!this.bridge.runLeakSelfTest) {
      throw new Error("Desktop bridge does not expose native runLeakSelfTest");
    }
    return this.bridge.runLeakSelfTest(settings);
  }

  pickImportSource(sourceKind: MigrationSourceKind): Promise<string | null> {
    if (!this.bridge.pickImportSource) {
      return Promise.resolve(null);
    }
    return this.bridge.pickImportSource(sourceKind);
  }

  previewMigration(
    sourceDir: string,
    options: MigrationScanOptions,
  ): Promise<MigrationPlanSummary> {
    if (!this.bridge.previewMigration) {
      return Promise.reject(new Error("Desktop bridge does not expose previewMigration"));
    }
    return this.bridge.previewMigration(sourceDir, options);
  }

  executeMigration(
    sourceDir: string,
    options: MigrationScanOptions,
    authorizeRoots: boolean,
  ): Promise<MigrationExecutionReport> {
    if (!this.bridge.executeMigration) {
      return Promise.reject(new Error("Desktop bridge does not expose executeMigration"));
    }
    return this.bridge.executeMigration(sourceDir, options, authorizeRoots);
  }
}
