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
  ClusterSiblingSummary,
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

export type TransportMode = "https" | "ipc";

export type WsConnectionState =
  | "disconnected"
  | "connecting"
  | "connected"
  | "reconnecting"
  | "error";

export interface TransportSessionContext {
  mode: TransportMode;
  authenticated: boolean;
  scope: RbacScope;
  tokenId?: string;
  expiresAtMs?: number | null;
  isLocalIpc: boolean;
  basePath: string;
  approvedSaveRoots: string[];
  allowStandardRemoteDeleteFiles: boolean;
  canApplyInPlaceUpdate?: boolean;
  spkiFingerprintHex?: string;
}

export class ApiTransportError extends Error {
  readonly status: number;
  readonly code: string;
  readonly requiredScope?: RbacScope;
  readonly siblings?: ClusterSiblingSummary[];

  constructor(status: number, envelope: Partial<ErrorEnvelope>, fallbackMsg?: string) {
    const message = envelope.message ?? envelope.error ?? fallbackMsg ?? `HTTP ${status}`;
    super(message);
    this.name = "ApiTransportError";
    this.status = status;
    this.code = envelope.code ?? "transport_error";
    this.requiredScope = envelope.required_scope;
    this.siblings = Array.isArray(envelope.siblings) ? envelope.siblings : undefined;
  }
}

export interface DesktopBridgeEnvironment {
  isLocalIpc: boolean;
  scope: RbacScope;
  basePath?: string;
  approvedSaveRoots?: string[];
  allowStandardRemoteDeleteFiles?: boolean;
  canApplyInPlaceUpdate?: boolean;
}

export interface DesktopBridgeRequest {
  method: "GET" | "POST" | "PUT" | "DELETE";
  path: string;
  query?: Record<string, string | number | boolean | undefined>;
  body?: unknown;
}

export interface DesktopBridgeResponse<T = unknown> {
  status: number;
  data: T;
  error?: ErrorEnvelope;
}

/**
 * Local IPC bridge injected into `window.__BT_DESKTOP_BRIDGE__` by the Tauri v2 desktop shell.
 * Operates over `0600` Unix socket / Owner-DACL Named Pipe with zero localhost TCP ports.
 */
export interface BtDesktopBridge {
  getEnvironment?: () => Promise<DesktopBridgeEnvironment>;
  request: <T = unknown>(req: DesktopBridgeRequest) => Promise<DesktopBridgeResponse<T>>;
  subscribeDeltaSync: (
    sinceRid: number,
    onPacket: (packet: DeltaSyncPacket) => void,
    onStateChange?: (state: WsConnectionState) => void,
  ) => () => void;
  resolveStreamUrl?: (torrentId: number, fileIndex: number, rawStreamUrl: string) => string;
  pickDirectory?: () => Promise<string | null>;
  removeApprovedSaveRoot?: (path: string) => Promise<string[] | null>;
  revealPath?: (path: string) => Promise<void>;
  runLeakSelfTest?: (settings: AppSettings) => Promise<LeakSelfTestReport>;
  setCloseToTray?: (enabled: boolean) => Promise<void>;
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
  installVerifiedUpdate?: () => Promise<void>;
}

declare global {
  interface Window {
    __BT_DESKTOP_BRIDGE__?: BtDesktopBridge;
  }
}

export interface ControlTransport {
  readonly mode: TransportMode;
  getSessionContext(): TransportSessionContext;
  setBaseUrl?(rawBaseUrl: string): void;
  setCredentials(cred: IssuedCredential | { bearerToken: string; scope: RbacScope }): void;
  clearCredentials(): void;

  health(): Promise<HealthResponse>;
  pair(req: PairExchangeRequest, explicitEndpointUrl?: string): Promise<IssuedCredential>;
  login(req: LoginRequest): Promise<IssuedCredential>;
  logout?(): Promise<void>;
  createPairQr(req?: CreatePairQrRequest): Promise<QrPairingTicket>;
  listTokens(): Promise<TokenMetadata[]>;
  mintToken(req: MintTokenRequest): Promise<IssuedCredential>;
  revokeToken(tokenId: string): Promise<{ revoked: string }>;

  getStatus(): Promise<StatusResponse>;
  listTorrents(query: TorrentListQuery): Promise<PaginatedTorrentsResponse>;
  addTorrent(req: AddTorrentRequest): Promise<AddTorrentResponse>;
  createTorrent?(req: CreateTorrentRequest): Promise<CreateTorrentResponse>;
  getTorrent(id: number): Promise<TorrentView>;
  getTorrentFiles(id: number): Promise<TorrentFilesResponse>;
  getTorrentCluster?(id: number): Promise<TorrentClusterView>;
  relocateTorrentCluster?(id: number, req: ClusterRelocateRequest): Promise<ClusterRelocateResponse>;
  getTorrentTrackers?(id: number): Promise<TorrentTrackersResponse>;
  getTrackerSummary?(): Promise<TrackerSummaryResponse>;
  batchEditTrackers?(req: TrackerBatchEditRequest): Promise<TrackerBatchEditReport>;
  getTrackerPolicies?(): Promise<TrackerPoliciesResponse>;
  setTrackerPolicies?(req: TrackerPoliciesPutRequest): Promise<TrackerPoliciesResponse>;
  inspectTorrentFile?(id: number, fileIndex: number): Promise<FileInspectResponse>;
  scanTorrentFile?(id: number, fileIndex: number): Promise<LocalScanResponse>;
  pauseTorrent(id: number): Promise<{ id: number; paused: boolean; rid: number }>;
  resumeTorrent(id: number): Promise<{ id: number; paused: boolean; rid: number }>;
  recheckTorrent(id: number): Promise<{ id: number; rechecking: boolean; rid: number }>;
  setTorrentOptions(
    id: number,
    opts: TorrentOptionsRequest,
  ): Promise<{ id: number; rid: number }>;
  selectTorrentFiles?(
    id: number,
    req: SelectFilesRequest,
  ): Promise<{ id: number; selected: boolean; rid: number }>;
  releaseTorrentQuarantine?(id: number): Promise<{ id: number; released: boolean; rid: number }>;
  removeTorrent(
    id: number,
    deleteFiles: boolean,
    deleteMode?: ClusterDeleteMode,
  ): Promise<RemoveTorrentResponse>;

  getAdminNetwork?(): Promise<AdminNetworkResponse>;
  updateAdminNetwork(settings: Partial<AppSettings>): Promise<AdminNetworkUpdateResponse>;
  updateAdminHooks(settings: Partial<AppSettings>): Promise<{ updated: string }>;
  getAutomationSchedule?(): Promise<AutomationScheduleResponse>;
  updateAutomationSchedule?(patch: AutomationSchedulePatch): Promise<AutomationScheduleResponse>;
  getLifecycleStatus?(): Promise<LifecycleStatusSnapshot>;
  updateLifecycleConfig?(config: LifecycleConfig): Promise<LifecycleStatusSnapshot>;
  scanOrphans?(req?: OrphanScanRequest): Promise<OrphanScanReport>;
  sweepOrphans?(req: OrphanSweepRequest): Promise<OrphanSweepReport>;
  getDiagnostics?(): Promise<DiagnosticsBundle>;
  getDebugLogs?(limit?: number): Promise<DebugLogStatusResponse>;
  setDebugMode?(enabled: boolean): Promise<DebugLogStatusResponse>;
  clearDebugLogs?(): Promise<DebugLogStatusResponse>;
  getUpdateStatus?(): Promise<UpdateStatusSnapshot>;
  updateUpdateConfig?(patch: UpdateConfigPatch): Promise<UpdateStatusSnapshot>;
  checkForUpdates?(): Promise<UpdateStatusSnapshot>;
  downloadUpdate?(req?: UpdateDownloadRequest): Promise<UpdateDownloadReport>;
  getAdminSecrets(): Promise<AdminSecretsResponse>;
  shutdownDaemon(): Promise<{ shutting_down: boolean }>;

  subscribeDeltaSync(
    sinceRid: number,
    onPacket: (packet: DeltaSyncPacket) => void,
    onStateChange?: (state: WsConnectionState) => void,
  ): () => void;

  resolveStreamUrl(rawStreamUrl: string, torrentId: number, fileIndex: number): string | null;
  pickDirectory?(): Promise<string | null>;
  removeApprovedSaveRoot?(path: string): Promise<string[] | null>;
  runLeakSelfTest?(settings: AppSettings): Promise<LeakSelfTestReport>;
  pickImportSource?(sourceKind: MigrationSourceKind): Promise<string | null>;
  previewMigration?(
    sourceDir: string,
    options: MigrationScanOptions,
  ): Promise<MigrationPlanSummary>;
  executeMigration?(
    sourceDir: string,
    options: MigrationScanOptions,
    authorizeRoots: boolean,
  ): Promise<MigrationExecutionReport>;
}
