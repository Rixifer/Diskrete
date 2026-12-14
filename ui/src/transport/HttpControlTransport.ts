import { sanitizeStreamUrl } from "../security/urlSafety";

const DEFAULT_REQUEST_TIMEOUT_MS = 30_000;
const LONG_REQUEST_TIMEOUT_MS = 5 * 60_000;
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
import type { AppSettings } from "../types/settings";
import {
  buildWebSocketUrl,
  detectDefaultBasePath,
  joinBaseUrl,
  normalizeBaseUrl,
  type NormalizedBaseUrl,
} from "./baseUrl";
import {
  ApiTransportError,
  type ControlTransport,
  type TransportSessionContext,
  type WsConnectionState,
} from "./ControlTransport";
import {
  advanceDeltaResume,
  createDeltaResumeState,
  deltaResumeRid,
  interruptDeltaResume,
} from "./deltaResume";

export interface HttpTransportOptions {
  baseUrl?: string;
  initialScope?: RbacScope;
  initialAuthenticated?: boolean;
  initialBearerToken?: string;
  approvedSaveRoots?: string[];
  allowStandardRemoteDeleteFiles?: boolean;
  fetchFn?: typeof fetch;
  webSocketFactory?: (url: string) => WebSocket;
}

export class HttpControlTransport implements ControlTransport {
  readonly mode = "https" as const;
  private base: NormalizedBaseUrl;
  private bearerToken: string | null;
  private sessionCtx: TransportSessionContext;
  private readonly fetchFn: typeof fetch;
  private readonly webSocketFactory?: (url: string) => WebSocket;

  constructor(options: HttpTransportOptions = {}) {
    const rawBase = options.baseUrl ?? detectDefaultBasePath();
    this.base = normalizeBaseUrl(rawBase);
    this.bearerToken = options.initialBearerToken ?? null;
    this.fetchFn = options.fetchFn ?? ((input, init) => globalThis.fetch(input, init));
    this.webSocketFactory = options.webSocketFactory;
    this.sessionCtx = {
      mode: "https",
      authenticated: Boolean(options.initialAuthenticated || options.initialBearerToken),
      scope: options.initialScope ?? "ReadOnly",
      isLocalIpc: false,
      basePath: this.base.basePath,
      approvedSaveRoots: options.approvedSaveRoots ?? ["/downloads", "/media/movies", "/media/tv"],
      allowStandardRemoteDeleteFiles: options.allowStandardRemoteDeleteFiles ?? false,
    };
  }

  getSessionContext(): TransportSessionContext {
    return { ...this.sessionCtx };
  }

  setBaseUrl(rawBaseUrl: string): void {
    this.base = normalizeBaseUrl(rawBaseUrl);
    this.sessionCtx.basePath = this.base.basePath;
  }

  private isSameOriginBase(): boolean {
    if (!this.base.origin) {
      return true;
    }
    if (typeof window !== "undefined") {
      return this.base.origin === window.location.origin.toLowerCase();
    }
    return false;
  }

  setCredentials(cred: IssuedCredential | { bearerToken: string; scope: RbacScope }): void {
    if ("raw_token" in cred) {
      // On same-origin HTTPS sessions the server issues an HttpOnly cookie; avoid retaining
      // raw bearer secrets in JS memory when cookie auth handles subsequent requests.
      this.bearerToken = this.isSameOriginBase() ? null : (cred.raw_token || null);
      this.sessionCtx = {
        ...this.sessionCtx,
        authenticated: true,
        scope: cred.scope,
        tokenId: cred.token_id,
        expiresAtMs: cred.expires_at_ms ?? null,
      };
    } else {
      this.bearerToken = cred.bearerToken;
      this.sessionCtx = {
        ...this.sessionCtx,
        authenticated: true,
        scope: cred.scope,
      };
    }
  }

  clearCredentials(): void {
    this.bearerToken = null;
    this.sessionCtx = {
      ...this.sessionCtx,
      authenticated: false,
      scope: "ReadOnly",
      tokenId: undefined,
      expiresAtMs: undefined,
    };
  }

  updateApprovedSaveRoots(roots: string[], allowDeleteFiles?: boolean): void {
    this.sessionCtx = {
      ...this.sessionCtx,
      approvedSaveRoots: [...roots],
      allowStandardRemoteDeleteFiles:
        allowDeleteFiles ?? this.sessionCtx.allowStandardRemoteDeleteFiles,
    };
  }

  private async requestJson<T>(
    method: "GET" | "POST" | "PUT" | "DELETE",
    routeOrUrl: string,
    body?: unknown,
    isAbsoluteUrl = false,
    signal?: AbortSignal,
    timeoutMs: number | null = DEFAULT_REQUEST_TIMEOUT_MS,
  ): Promise<T> {
    const url = isAbsoluteUrl ? routeOrUrl : joinBaseUrl(this.base, routeOrUrl);
    const headers: Record<string, string> = {};
    if (this.bearerToken) {
      headers["Authorization"] = `Bearer ${this.bearerToken}`;
    }

    let serializedBody: string | undefined;
    if (body !== undefined) {
      headers["Content-Type"] = "application/json";
      serializedBody = JSON.stringify(body);
    } else if (method === "POST" || method === "PUT") {
      headers["Content-Type"] = "application/json";
      serializedBody = "{}";
    }

    const timeoutSignal =
      timeoutMs !== null &&
      timeoutMs > 0 &&
      typeof AbortSignal !== "undefined" &&
      typeof AbortSignal.timeout === "function"
        ? AbortSignal.timeout(timeoutMs)
        : undefined;
    let effectiveSignal: AbortSignal | undefined = signal ?? timeoutSignal;
    if (signal && timeoutSignal) {
      if (typeof AbortSignal.any === "function") {
        effectiveSignal = AbortSignal.any([signal, timeoutSignal]);
      } else {
        const combinedController = new AbortController();
        const abortFrom = (src: AbortSignal) => {
          combinedController.abort(src.reason);
        };
        if (signal.aborted) {
          abortFrom(signal);
        } else if (timeoutSignal.aborted) {
          abortFrom(timeoutSignal);
        } else {
          signal.addEventListener("abort", () => abortFrom(signal), { once: true });
          timeoutSignal.addEventListener("abort", () => abortFrom(timeoutSignal), { once: true });
        }
        effectiveSignal = combinedController.signal;
      }
    }

    let resp: Response;
    let text: string;
    try {
      resp = await this.fetchFn(url, {
        method,
        headers,
        credentials: "same-origin",
        body: serializedBody,
        signal: effectiveSignal,
      });
      text = await resp.text();
    } catch (err) {
      const isTimeoutErr =
        (Boolean(timeoutSignal?.aborted) && !signal?.aborted) ||
        (err instanceof Error && err.name === "TimeoutError") ||
        (typeof err === "object" &&
          err !== null &&
          "name" in err &&
          (err as { name?: unknown }).name === "TimeoutError");
      if (isTimeoutErr) {
        throw new ApiTransportError(408, {
          code: "request_timeout",
          error:
            "Request timed out waiting for the daemon; the operation may still be running on the daemon.",
        });
      }
      throw err;
    }
    let parsed: unknown = undefined;
    if (text) {
      try {
        parsed = JSON.parse(text);
      } catch {
        parsed = undefined;
      }
    }

    if (!resp.ok) {
      const env: Partial<ErrorEnvelope> =
        parsed && typeof parsed === "object" ? (parsed as Partial<ErrorEnvelope>) : {};
      throw new ApiTransportError(resp.status, env, text || `HTTP ${resp.status}`);
    }

    return parsed as T;
  }

  async health(): Promise<HealthResponse> {
    return this.requestJson<HealthResponse>("GET", "/api/v1/health");
  }

  async pair(req: PairExchangeRequest, explicitEndpointUrl?: string): Promise<IssuedCredential> {
    if (explicitEndpointUrl) {
      let targetOrigin = "";
      try {
        targetOrigin = new URL(explicitEndpointUrl).origin.toLowerCase();
      } catch {
        throw new ApiTransportError(400, {
          code: "invalid_pairing_url",
          error: "Invalid pairing endpoint URL.",
        });
      }
      const expectedOrigin =
        this.base.origin ||
        (typeof window !== "undefined" ? window.location.origin.toLowerCase() : "");
      if (expectedOrigin && targetOrigin !== expectedOrigin) {
        throw new ApiTransportError(403, {
          code: "cross_origin_pairing_blocked",
          error: "Cross-origin pairing requests are blocked; open the pairing URL on the target host.",
        });
      }
    }
    const target = explicitEndpointUrl ?? "/pair";
    const isAbs = Boolean(explicitEndpointUrl);
    const cred = await this.requestJson<IssuedCredential>("POST", target, req, isAbs);
    this.setCredentials(cred);
    return cred;
  }

  async login(req: LoginRequest): Promise<IssuedCredential> {
    const cred = await this.requestJson<IssuedCredential>("POST", "/api/v1/auth/login", req);
    this.setCredentials(cred);
    return cred;
  }

  async logout(): Promise<void> {
    try {
      await this.requestJson<{ logged_out?: boolean }>("POST", "/api/v1/auth/logout", {});
    } catch {
      // Best-effort server revocation; always clear local session state below.
    } finally {
      this.clearCredentials();
    }
  }

  async createPairQr(req: CreatePairQrRequest = {}): Promise<QrPairingTicket> {
    return this.requestJson<QrPairingTicket>("POST", "/api/v1/auth/pair-qr", req);
  }

  async listTokens(): Promise<TokenMetadata[]> {
    return this.requestJson<TokenMetadata[]>("GET", "/api/v1/auth/tokens");
  }

  async mintToken(req: MintTokenRequest): Promise<IssuedCredential> {
    return this.requestJson<IssuedCredential>("POST", "/api/v1/auth/tokens", req);
  }

  async revokeToken(tokenId: string): Promise<{ revoked: string }> {
    return this.requestJson<{ revoked: string }>(
      "DELETE",
      `/api/v1/auth/tokens/${encodeURIComponent(tokenId)}`,
    );
  }

  async getStatus(): Promise<StatusResponse> {
    return this.requestJson<StatusResponse>("GET", "/api/v1/status");
  }

  async listTorrents(query: TorrentListQuery): Promise<PaginatedTorrentsResponse> {
    const params = new URLSearchParams();
    if (query.filter) params.set("filter", query.filter);
    if (query.search) params.set("search", query.search);
    if (query.tracker_domain) params.set("tracker_domain", query.tracker_domain);
    if (query.sort) params.set("sort", query.sort);
    if (query.desc !== undefined) params.set("desc", String(query.desc));
    if (query.offset !== undefined) params.set("offset", String(query.offset));
    if (query.limit !== undefined) params.set("limit", String(query.limit));
    const qs = params.toString();
    const route = qs ? `/api/v1/torrents?${qs}` : "/api/v1/torrents";
    return this.requestJson<PaginatedTorrentsResponse>("GET", route);
  }

  async addTorrent(req: AddTorrentRequest): Promise<AddTorrentResponse> {
    return this.requestJson<AddTorrentResponse>("POST", "/api/v1/torrents", req);
  }

  async createTorrent(req: CreateTorrentRequest): Promise<CreateTorrentResponse> {
    return this.requestJson<CreateTorrentResponse>(
      "POST",
      "/api/v1/torrents/create",
      req,
      false,
      undefined,
      null,
    );
  }

  async getTorrent(id: number): Promise<TorrentView> {
    return this.requestJson<TorrentView>("GET", `/api/v1/torrents/${id}`);
  }

  async getTorrentFiles(id: number): Promise<TorrentFilesResponse> {
    return this.requestJson<TorrentFilesResponse>("GET", `/api/v1/torrents/${id}/files`);
  }

  async getTorrentCluster(id: number): Promise<TorrentClusterView> {
    return this.requestJson<TorrentClusterView>("GET", `/api/v1/torrents/${id}/cluster`);
  }

  async relocateTorrentCluster(
    id: number,
    req: ClusterRelocateRequest,
  ): Promise<ClusterRelocateResponse> {
    return this.requestJson<ClusterRelocateResponse>(
      "POST",
      `/api/v1/torrents/${id}/cluster/relocate`,
      req,
      false,
      undefined,
      null,
    );
  }

  async getTorrentTrackers(id: number): Promise<TorrentTrackersResponse> {
    return this.requestJson<TorrentTrackersResponse>("GET", `/api/v1/torrents/${id}/trackers`);
  }

  async getTrackerSummary(): Promise<TrackerSummaryResponse> {
    return this.requestJson<TrackerSummaryResponse>("GET", "/api/v1/trackers/summary");
  }

  async batchEditTrackers(req: TrackerBatchEditRequest): Promise<TrackerBatchEditReport> {
    return this.requestJson<TrackerBatchEditReport>("POST", "/api/v1/trackers/batch-edit", req);
  }

  async getTrackerPolicies(): Promise<TrackerPoliciesResponse> {
    return this.requestJson<TrackerPoliciesResponse>("GET", "/api/v1/trackers/policies");
  }

  async setTrackerPolicies(req: TrackerPoliciesPutRequest): Promise<TrackerPoliciesResponse> {
    return this.requestJson<TrackerPoliciesResponse>("PUT", "/api/v1/trackers/policies", req);
  }

  async inspectTorrentFile(id: number, fileIndex: number): Promise<FileInspectResponse> {
    return this.requestJson<FileInspectResponse>(
      "POST",
      `/api/v1/torrents/${id}/inspect/${fileIndex}`,
      {},
      false,
      undefined,
      LONG_REQUEST_TIMEOUT_MS,
    );
  }

  async scanTorrentFile(id: number, fileIndex: number): Promise<LocalScanResponse> {
    return this.requestJson<LocalScanResponse>(
      "POST",
      `/api/v1/torrents/${id}/scan/${fileIndex}`,
      {},
      false,
      undefined,
      LONG_REQUEST_TIMEOUT_MS,
    );
  }

  async pauseTorrent(id: number): Promise<{ id: number; paused: boolean; rid: number }> {
    return this.requestJson("POST", `/api/v1/torrents/${id}/pause`, {});
  }

  async resumeTorrent(id: number): Promise<{ id: number; paused: boolean; rid: number }> {
    return this.requestJson("POST", `/api/v1/torrents/${id}/resume`, {});
  }

  async recheckTorrent(id: number): Promise<{ id: number; rechecking: boolean; rid: number }> {
    return this.requestJson("POST", `/api/v1/torrents/${id}/recheck`, {});
  }

  async setTorrentOptions(
    id: number,
    opts: TorrentOptionsRequest,
  ): Promise<{ id: number; rid: number }> {
    return this.requestJson("POST", `/api/v1/torrents/${id}/options`, opts);
  }

  async selectTorrentFiles(
    id: number,
    req: SelectFilesRequest,
  ): Promise<{ id: number; selected: boolean; rid: number }> {
    return this.requestJson("POST", `/api/v1/torrents/${id}/files/select`, req);
  }

  async releaseTorrentQuarantine(
    id: number,
  ): Promise<{ id: number; released: boolean; rid: number }> {
    return this.requestJson("POST", `/api/v1/torrents/${id}/quarantine/release`, {});
  }

  async removeTorrent(
    id: number,
    deleteFiles: boolean,
    deleteMode?: ClusterDeleteMode,
  ): Promise<RemoveTorrentResponse> {
    const modeQs =
      deleteFiles && deleteMode ? `&delete_mode=${encodeURIComponent(deleteMode)}` : "";
    return this.requestJson<RemoveTorrentResponse>(
      "DELETE",
      `/api/v1/torrents/${id}?delete_files=${deleteFiles ? "true" : "false"}${modeQs}`,
    );
  }

  async getAdminNetwork(): Promise<AdminNetworkResponse> {
    return this.requestJson<AdminNetworkResponse>("GET", "/api/v1/admin/network");
  }

  async updateAdminNetwork(settings: Partial<AppSettings>): Promise<AdminNetworkUpdateResponse> {
    return this.requestJson<AdminNetworkUpdateResponse>("PUT", "/api/v1/admin/network", settings);
  }

  async updateAdminHooks(settings: Partial<AppSettings>): Promise<{ updated: string }> {
    return this.requestJson<{ updated: string }>("PUT", "/api/v1/admin/hooks", settings);
  }

  async getAutomationSchedule(): Promise<AutomationScheduleResponse> {
    return this.requestJson<AutomationScheduleResponse>("GET", "/api/v1/automation/schedule");
  }

  async updateAutomationSchedule(
    patch: AutomationSchedulePatch,
  ): Promise<AutomationScheduleResponse> {
    return this.requestJson<AutomationScheduleResponse>(
      "PUT",
      "/api/v1/automation/schedule",
      patch,
    );
  }

  async getLifecycleStatus(): Promise<LifecycleStatusSnapshot> {
    return this.requestJson<LifecycleStatusSnapshot>("GET", "/api/v1/automation/lifecycle");
  }

  async updateLifecycleConfig(config: LifecycleConfig): Promise<LifecycleStatusSnapshot> {
    return this.requestJson<LifecycleStatusSnapshot>("PUT", "/api/v1/automation/lifecycle", config);
  }

  async scanOrphans(req: OrphanScanRequest = {}): Promise<OrphanScanReport> {
    return this.requestJson<OrphanScanReport>(
      "POST",
      "/api/v1/automation/orphans/scan",
      req,
      false,
      undefined,
      LONG_REQUEST_TIMEOUT_MS,
    );
  }

  async sweepOrphans(req: OrphanSweepRequest): Promise<OrphanSweepReport> {
    return this.requestJson<OrphanSweepReport>(
      "POST",
      "/api/v1/automation/orphans/sweep",
      req,
      false,
      undefined,
      LONG_REQUEST_TIMEOUT_MS,
    );
  }

  async getDiagnostics(): Promise<DiagnosticsBundle> {
    return this.requestJson<DiagnosticsBundle>("GET", "/api/v1/diagnostics");
  }

  async getDebugLogs(limit = 200): Promise<DebugLogStatusResponse> {
    return this.requestJson<DebugLogStatusResponse>(
      "GET",
      `/api/v1/diagnostics/logs?limit=${encodeURIComponent(String(limit))}`,
    );
  }

  async setDebugMode(enabled: boolean): Promise<DebugLogStatusResponse> {
    return this.requestJson<DebugLogStatusResponse>("PUT", "/api/v1/diagnostics/debug-mode", {
      enabled,
    });
  }

  async clearDebugLogs(): Promise<DebugLogStatusResponse> {
    return this.requestJson<DebugLogStatusResponse>("POST", "/api/v1/diagnostics/logs/clear", {});
  }

  async getUpdateStatus(): Promise<UpdateStatusSnapshot> {
    return this.requestJson<UpdateStatusSnapshot>("GET", "/api/v1/system/updates");
  }

  async updateUpdateConfig(patch: UpdateConfigPatch): Promise<UpdateStatusSnapshot> {
    return this.requestJson<UpdateStatusSnapshot>("PUT", "/api/v1/system/updates/config", patch);
  }

  async checkForUpdates(): Promise<UpdateStatusSnapshot> {
    return this.requestJson<UpdateStatusSnapshot>("POST", "/api/v1/system/updates/check", {});
  }

  async downloadUpdate(req: UpdateDownloadRequest = {}): Promise<UpdateDownloadReport> {
    return this.requestJson<UpdateDownloadReport>(
      "POST",
      "/api/v1/system/updates/download",
      req,
      false,
      undefined,
      null,
    );
  }

  async getAdminSecrets(): Promise<AdminSecretsResponse> {
    return this.requestJson<AdminSecretsResponse>("GET", "/api/v1/admin/secrets");
  }

  async shutdownDaemon(): Promise<{ shutting_down: boolean }> {
    return this.requestJson<{ shutting_down: boolean }>("POST", "/api/v1/admin/shutdown", {});
  }

  subscribeDeltaSync(
    sinceRid: number,
    onPacket: (packet: DeltaSyncPacket) => void,
    onStateChange?: (state: WsConnectionState) => void,
  ): () => void {
    let closedByCaller = false;
    // The resume rid advances only once a revision has been delivered completely: every chunk
    // of a chunked update shares one rid, so a stream cut mid-series must not resume from it.
    let resume = createDeltaResumeState(sinceRid);
    let socket: WebSocket | null = null;
    let reconnectTimer: ReturnType<typeof setTimeout> | null = null;
    let attempt = 0;

    const connect = () => {
      if (closedByCaller) return;
      onStateChange?.(attempt === 0 ? "connecting" : "reconnecting");
      const wsUrl = buildWebSocketUrl(this.base, deltaResumeRid(resume));

      try {
        socket = this.webSocketFactory ? this.webSocketFactory(wsUrl) : new WebSocket(wsUrl);
      } catch {
        onStateChange?.("error");
        scheduleReconnect();
        return;
      }

      socket.onopen = () => {
        onStateChange?.("connected");
      };

      socket.onmessage = (ev: MessageEvent) => {
        if (typeof ev.data !== "string") return;
        try {
          const pkt = JSON.parse(ev.data) as DeltaSyncPacket;
          if (pkt && typeof pkt === "object" && typeof pkt.rid === "number") {
            attempt = 0;
            resume = advanceDeltaResume(resume, pkt).state;
          }
          onPacket(pkt);
        } catch {
          // Ignore malformed frame safely.
        }
      };

      socket.onerror = () => {
        onStateChange?.("error");
      };

      socket.onclose = () => {
        socket = null;
        // A series cut short by this close can never be completed by the next connection:
        // abandon it so the reconnect asks for a complete full update (`since_rid=0`).
        resume = interruptDeltaResume(resume);
        if (closedByCaller) {
          onStateChange?.("disconnected");
        } else {
          scheduleReconnect();
        }
      };
    };

    const scheduleReconnect = () => {
      if (closedByCaller) return;
      attempt += 1;
      const delayMs = Math.min(10_000, 400 * Math.pow(2, Math.min(attempt, 5)));
      reconnectTimer = setTimeout(connect, delayMs);
    };

    connect();

    return () => {
      closedByCaller = true;
      if (reconnectTimer !== null) {
        clearTimeout(reconnectTimer);
      }
      if (socket) {
        socket.close();
        socket = null;
      }
      onStateChange?.("disconnected");
    };
  }

  resolveStreamUrl(rawStreamUrl: string, torrentId: number, fileIndex: number): string | null {
    const candidate = rawStreamUrl.trim() || `/api/v1/torrents/${torrentId}/stream/${fileIndex}`;
    const safe = sanitizeStreamUrl(candidate);
    if (!safe) {
      return null;
    }
    const resolved = joinBaseUrl(this.base, `/api/v1/torrents/${torrentId}/stream/${fileIndex}`);
    if (this.base.origin.startsWith("https://")) {
      return sanitizeStreamUrl(resolved, true, this.base.origin);
    }
    return resolved;
  }
}
