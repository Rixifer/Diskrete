// Control-plane (`bt-api`) TypeScript contracts matching Rust serde JSON serialization.

export type RbacScope =
  | "ReadOnly"
  | "StandardRemote"
  | "StreamOnly"
  | "DesktopUi"
  | "ArrAutomation"
  | "Admin";

export type TorrentUiState =
  | "paused"
  | "fetching_metadata"
  | "downloading"
  | "seeding"
  | "completed";

export type TorrentFilter =
  | "all"
  | "active"
  | "downloading"
  | "seeding"
  | "paused"
  | "completed"
  | "unregistered";

export type TorrentSortField =
  | "id"
  | "name"
  | "size"
  | "progress"
  | "left_bytes"
  | "downloaded"
  | "uploaded"
  | "peers";

export interface TorrentView {
  id: number;
  generation: number;
  name: string;
  info_hash_v1: string;
  info_hash_v2?: string | null;
  save_path: string;
  ui_state: TorrentUiState;
  is_private: boolean;
  paused: boolean;
  metadata_known: boolean;
  is_finished: boolean;
  is_seeding: boolean;
  progress_ppm: number;
  num_pieces: number;
  num_have: number;
  num_flushed: number;
  total_size: number;
  left_bytes: number;
  uploaded_delta: number;
  downloaded_delta: number;
  connected_peers: number;
  known_peers: number;
  banned_peers: number;
  encrypted_peers?: number;
  mse_fallback_peers?: number;
  blocked_internal_peers?: number;
  awaiting_file_selection?: boolean;
  paused_for_exit_change?: boolean;
  quarantine_reason?: string | null;
  has_unregistered_tracker?: boolean;
  primary_tracker_domain?: string | null;
  download_rate_bps?: number;
  upload_rate_bps?: number;
  eta_secs?: number | null;
  eta_cleared?: boolean;
}

export interface TorrentPatch {
  id: number;
  name?: string;
  save_path?: string;
  ui_state?: TorrentUiState;
  paused?: boolean;
  metadata_known?: boolean;
  is_finished?: boolean;
  is_seeding?: boolean;
  progress_ppm?: number;
  num_pieces?: number;
  num_have?: number;
  num_flushed?: number;
  total_size?: number;
  left_bytes?: number;
  uploaded_delta?: number;
  downloaded_delta?: number;
  connected_peers?: number;
  known_peers?: number;
  banned_peers?: number;
  encrypted_peers?: number;
  mse_fallback_peers?: number;
  blocked_internal_peers?: number;
  awaiting_file_selection?: boolean;
  paused_for_exit_change?: boolean;
  quarantine_reason?: string | null;
  quarantine_cleared?: boolean;
  has_unregistered_tracker?: boolean;
  primary_tracker_domain?: string | null;
  primary_tracker_domain_cleared?: boolean;
  download_rate_bps?: number;
  upload_rate_bps?: number;
  eta_secs?: number | null;
  eta_cleared?: boolean;
}

export interface ServerStatsView {
  rid: number;
  total_torrents: number;
  active_torrents: number;
  paused_torrents: number;
  seeding_torrents: number;
  connected_peers: number;
  total_uploaded: number;
  total_downloaded: number;
  encrypted_peers?: number;
  mse_fallback_peers?: number;
  blocked_internal_peers?: number;
  total_download_rate_bps?: number;
  total_upload_rate_bps?: number;
}

/** Rust flattens `DeltaSyncFrame` onto `DeltaSyncPacket`. */
export interface DeltaSyncPacket {
  rid: number;
  full_update: boolean;
  removed: number[];
  torrents?: TorrentView[];
  patches?: TorrentPatch[];
  server_stats: ServerStatsView;
  chunk_index?: number;
  chunk_total?: number;
}

export interface TorrentListQuery {
  filter?: TorrentFilter;
  search?: string;
  tracker_domain?: string;
  sort?: TorrentSortField;
  desc?: boolean;
  offset?: number;
  limit?: number;
}

export interface PaginatedTorrentsResponse {
  rid: number;
  total_torrents: number;
  total_matching: number;
  offset: number;
  limit: number;
  items: TorrentView[];
}

export interface PrivacyHealthView {
  compartment_mode: string;
  compartment_ready: boolean;
  bound_interface?: string | null;
  dns_policy: string;
  ipv6_leak_risk: boolean;
  ipv6_leak_risk_unknown?: boolean;
  encrypted_peers: number;
  total_peers: number;
  mse_fallback_peers: number;
  blocked_internal_peers: number;
  vpn_nat_pmp_enabled: boolean;
  mapped_external_port?: number | null;
  compartment_assurance?: string;
  compartment_assurance_detail?: string;
  external_ip_warning?: string;
}

export interface RoleSandboxStatus {
  tier: string;
  landlock_abi?: number;
  seccomp_mode?: string;
  job_object_applied: boolean;
  mitigations_applied: boolean;
  restricted_token_or_lpac: boolean;
  seatbelt_applied: boolean;
  detail: string;
}

export interface SandboxDiagnosticsView {
  engine?: RoleSandboxStatus;
  parser_worker?: RoleSandboxStatus;
  exec_launcher?: RoleSandboxStatus;
  wfp_helper?: RoleSandboxStatus;
}

export interface StatusResponse {
  stats: ServerStatsView;
  client_ip: string;
  lan_https_authority?: string;
  cert_spki_sha256?: string;
  compartment_policy?: string;
  compartment_ready?: boolean;
  restart_required?: boolean;
  respawn_required?: boolean;
  privacy_health?: PrivacyHealthView;
  sandbox_tiers?: SandboxDiagnosticsView | null;
}

export interface AdminNetworkUpdateResponse {
  updated: string;
  applied?: boolean;
  restart_required?: boolean;
  respawn_required?: boolean;
  live_compartment?: string;
  live_compartment_ready?: boolean;
}

export interface DetectedInterfaceInfo {
  name: string;
  ipv4_addrs: string[];
  ipv6_addrs: string[];
  has_dns: boolean;
  likely_vpn: boolean;
}

export interface LivePolicyDetails {
  mode: "vpn_interface" | "socks5_proxy" | "i2p_sam" | "clearnet" | "unconfigured";
  vpn_interface_name?: string | null;
  strict_kill_switch?: boolean;
  suppress_v6_if_v4_only?: boolean;
  address_family?: "auto" | "ipv4_only" | "ipv6_only";
  dns_policy?: "interface_dns_only" | "bound_doh" | "bound_dot" | "proxy_remote_only";
  doh_or_dot_endpoints?: string;
  socks5_host?: string | null;
  socks5_port?: number | null;
  socks5_proxy_hostnames?: boolean;
  socks5_udp_associate?: boolean;
  socks5_bind_interface?: string | null;
  i2p_sam_endpoint?: string | null;
}

export interface LocalScannerInfo {
  available: boolean;
  engine_name?: string | null;
}

export type ScanVerdictBucket =
  | "clean"
  | "pua_or_crack"
  | "malware"
  | "unavailable"
  | "error";

export interface FileInspectResponse {
  rel_path: string;
  exists: boolean;
  bytes_on_disk: number;
  sha256_hex?: string | null;
  magic_kind?: string | null;
  magic_mismatch_warning?: string | null;
  static_warnings?: string[];
}

export interface LocalScanResponse {
  rel_path: string;
  engine?: string | null;
  bucket: ScanVerdictBucket;
  threat_name?: string | null;
  summary: string;
}

export interface AdminNetworkResponse {
  network?: Record<string, unknown>;
  default_save_path?: string;
  approved_save_roots?: string[];
  live_compartment?: string;
  live_compartment_ready?: boolean;
  live_policy_details?: LivePolicyDetails;
  detected_interfaces?: DetectedInterfaceInfo[];
  local_scanner?: LocalScannerInfo;
  restart_required?: boolean;
  respawn_required?: boolean;
}

export type FilenameRiskLevel = "safe" | "routine_software" | "high_risk";

export type TorrentSafetyProfile = "media" | "software" | "mixed";

export interface FilenameSafetyVerdict {
  safe_display_name: string;
  has_dangerous_extension: boolean;
  matched_extension?: string | null;
  has_double_extension_spoof: boolean;
  has_bidi_override: boolean;
  is_flagged: boolean;
  risk_level: FilenameRiskLevel;
  default_selected: boolean;
  reasons?: string[];
}

export interface BandwidthLimits {
  download_kib_s: number;
  upload_kib_s: number;
}

export interface AutomationScheduleResponse {
  enabled: boolean;
  manual_override: boolean | null;
  normal_limits: BandwidthLimits;
  alt_limits: BandwidthLimits;
  hour_grid_utc: boolean[];
  alt_active_now: boolean;
  effective_limits: BandwidthLimits;
}

export interface AutomationSchedulePatch {
  enabled?: boolean;
  manual_override?: boolean;
  clear_manual_override?: boolean;
  normal_limits?: BandwidthLimits;
  alt_limits?: BandwidthLimits;
  hour_grid_utc?: boolean[];
  toggle_manual_override?: boolean;
  week_minute?: number;
}

export interface DiagnosticsScheduleSummary {
  enabled: boolean;
  alt_active_now: boolean;
  manual_override: boolean | null;
  normal_limits: BandwidthLimits;
  alt_limits: BandwidthLimits;
  active_minute_count: number;
}

export interface DiagnosticsBundle {
  schema_version: number;
  client_version: string;
  target_os: string;
  target_arch: string;
  generated_unix_secs: number;
  compartment_policy: string;
  compartment_ready: boolean;
  restart_required: boolean;
  respawn_required: boolean;
  privacy_health: PrivacyHealthView;
  sandbox_tiers?: SandboxDiagnosticsView | null;
  stats: ServerStatsView;
  bandwidth_schedule: DiagnosticsScheduleSummary;
  debug_mode_enabled?: boolean;
  recent_log_lines: string[];
  redaction_notice: string;
}

export interface DebugLogStatusResponse {
  enabled: boolean;
  log_path: string;
  log_dir: string;
  file_size_bytes: number;
  max_bytes: number;
  lines: string[];
  redaction_notice: string;
}

export interface FileEntryView {
  file_index: number;
  rel_path: string;
  start_offset: number;
  length: number;
  is_pad: boolean;
  stream_url: string;
  safety?: FilenameSafetyVerdict;
}

export interface TorrentFilesResponse {
  id: number;
  name: string;
  total_size: number;
  piece_length: number;
  num_pieces: number;
  sequential: boolean;
  metadata_known: boolean;
  header_pieces: number[];
  safety_profile?: TorrentSafetyProfile;
  files: FileEntryView[];
}

export interface AddTorrentRequest {
  id?: number;
  magnet?: string;
  torrent_base64?: string;
  save_path: string;
  sequential?: boolean;
  paused?: boolean;
  pause_on_metadata?: boolean;
  initial_peers?: string[];
}

export interface SelectFilesRequest {
  selected_indices: number[];
  resume?: boolean;
}

export interface AddTorrentResponse {
  id: number;
  rid: number;
}

export interface TorrentOptionsRequest {
  sequential?: boolean;
}

export interface PairExchangeRequest {
  code: string;
  ttl_ms?: number;
}

export interface LoginRequest {
  password: string;
  ttl_ms?: number;
}

export interface CreatePairQrRequest {
  scope?: RbacScope;
}

export interface MintTokenRequest {
  scope: RbacScope;
  ttl_ms?: number;
  is_cookie_session?: boolean;
}

export interface AlternatePairingEndpoint {
  label: string;
  kind: "tailscale" | "wireguard" | "custom";
  authority: string;
  pairing_url: string;
}

export interface QrPairingTicket {
  ticket_id: string;
  code: string;
  scope: RbacScope;
  expires_at_ms: number;
  pairing_url: string;
  alternate_endpoints?: AlternatePairingEndpoint[];
}

export interface IssuedCredential {
  token_id: string;
  raw_token: string;
  cookie_value: string;
  scope: RbacScope;
  expires_at_ms?: number | null;
}

export interface TokenMetadata {
  token_id: string;
  scope: RbacScope;
  expires_at_ms?: number | null;
  is_cookie_session: boolean;
}

export interface ErrorEnvelope {
  code: string;
  error: string;
  required_scope?: RbacScope;
  message?: string;
  torrent_id?: number;
  siblings?: ClusterSiblingSummary[];
}

export interface HealthResponse {
  status: string;
  rid: number;
}

export interface AdminSecretsResponse {
  vault: string;
  entries: unknown[];
}

export type MigrationSourceKind = "auto" | "qbittorrent" | "transmission";

export interface PathRemapRule {
  from_prefix: string;
  to_prefix: string;
}

export interface MigrationScanOptions {
  source_kind: MigrationSourceKind;
  path_remaps: PathRemapRule[];
  trust_fastresume_bitfield: boolean;
  lazy_verify_before_upload: boolean;
  force_paused: boolean;
  skip_missing_paths: boolean;
}

export type MigrationItemAction =
  | "import_ready"
  | "import_missing_path"
  | "already_exists"
  | "skipped_error";

export interface MigrationPreviewItem {
  index: number;
  source_kind: MigrationSourceKind;
  info_hash_hex: string;
  name: string;
  is_private: boolean;
  total_size: number;
  piece_count: number;
  have_pieces: number;
  original_save_path: string;
  remapped_save_path: string;
  save_path_exists: boolean;
  payload_present: boolean;
  paused: boolean;
  sequential: boolean;
  category?: string | null;
  tags: string[];
  uploaded_bytes: number;
  downloaded_bytes: number;
  file_remap_count: number;
  action: MigrationItemAction;
  warnings: string[];
  error?: string | null;
}

export interface MigrationCategoryPreview {
  name: string;
  original_save_path: string;
  remapped_save_path: string;
}

export interface MigrationPlanSummary {
  detected_kind: MigrationSourceKind;
  source_dir: string;
  total_found: number;
  ready_count: number;
  missing_path_count: number;
  already_exists_count: number;
  error_count: number;
  private_count: number;
  unique_save_roots: string[];
  categories: MigrationCategoryPreview[];
  items: MigrationPreviewItem[];
  truncated: boolean;
}

export interface MigrationExecutionReport {
  detected_kind?: MigrationSourceKind | null;
  total_scanned: number;
  imported_count: number;
  paused_missing_count: number;
  skipped_duplicates: number;
  skipped_errors: number;
  categories_merged: number;
  approved_roots_added: number;
  total_lazy_verify_pieces: number;
  warnings: string[];
  errors: string[];
}

export type TorrentCreateFormat = "v1" | "v2" | "hybrid";

export interface CreateTorrentRequest {
  source_path: string;
  format?: TorrentCreateFormat;
  piece_length?: number;
  is_private?: boolean;
  source?: string;
  name?: string;
  tracker_tiers?: string[][];
  web_seeds?: string[];
  comment?: string;
  deterministic?: boolean;
  use_default_excludes?: boolean;
  exclude_globs?: string[];
  start_seeding?: boolean;
  paused?: boolean;
  category?: string;
  tags?: string[];
}

export interface CreateTorrentResponse {
  torrent_base64: string;
  name: string;
  format: TorrentCreateFormat;
  info_hash_v1?: string | null;
  info_hash_v2?: string | null;
  is_single_file: boolean;
  is_private: boolean;
  source?: string | null;
  total_size: number;
  piece_length: number;
  piece_count: number;
  file_count: number;
  excluded_count: number;
  excluded_sample: string[];
  skipped_symlinks: number;
  magnet_uri?: string | null;
  warnings: string[];
  seeded_torrent_id?: number | null;
  rid: number;
}

export interface TrackerEntryView {
  url: string;
  domain: string;
  tier: number;
  status: string;
  error_class: string;
  fails: number;
  message: string;
  is_session_public_tracker: boolean;
}

export interface TorrentTrackersResponse {
  torrent_id: number;
  primary_domain?: string | null;
  has_unregistered_tracker: boolean;
  trackers: TrackerEntryView[];
}

export type ShareLimitMode = "match_any" | "match_all";
export type ShareLimitAction = "pause" | "remove";

export interface ShareLimitPolicy {
  max_ratio?: number | null;
  max_seeding_time_ms?: number | null;
  max_inactive_seeding_time_ms?: number | null;
  mode?: ShareLimitMode;
  action?: ShareLimitAction;
}

export interface TrackerDomainPolicy {
  domain: string;
  share_limit?: ShareLimitPolicy | null;
  download_limit_bps?: number | null;
  upload_limit_bps?: number | null;
}

export interface TrackerDomainSummaryEntry {
  domain: string;
  torrent_count: number;
  working_count: number;
  unregistered_count: number;
  error_count: number;
  policy?: TrackerDomainPolicy | null;
}

export interface TrackerSummaryResponse {
  domains: TrackerDomainSummaryEntry[];
}

export type TrackerBatchOperation =
  | {
      op: "swap_domain";
      from_domain: string;
      to_domain: string;
    }
  | {
      op: "rotate_passkey";
      domain?: string | null;
      new_passkey: string;
    }
  | {
      op: "replace_url";
      from_url: string;
      to_url: string;
    }
  | {
      op: "add_tracker";
      url: string;
      tier?: number | null;
    }
  | {
      op: "remove_domain";
      domain: string;
    };

export interface TrackerBatchEditRequest {
  torrent_ids?: number[];
  domain_filter?: string | null;
  unregistered_only?: boolean;
  dry_run?: boolean;
  operation: TrackerBatchOperation;
}

export interface TrackerBatchChangePreview {
  torrent_id: number;
  name: string;
  masked_before: string[][];
  masked_after: string[][];
  changed: boolean;
}

export interface TrackerBatchEditReport {
  dry_run: boolean;
  matched_torrents: number;
  updated_torrents: number;
  unchanged_torrents: number;
  skipped_errors: number;
  changes: TrackerBatchChangePreview[];
}

export interface TrackerPoliciesPutRequest {
  policies: TrackerDomainPolicy[];
  apply_existing?: boolean;
}

export interface TrackerPoliciesResponse {
  policies: TrackerDomainPolicy[];
  applied_torrents: number;
}

export interface LifecycleConfig {
  enabled: boolean;
  min_free_bytes?: number | null;
  resume_free_bytes?: number | null;
  unregistered_tag?: string | null;
  unregistered_grace_secs: number;
}

export type LifecyclePauseReason = "low_disk_space";

export interface LowSpacePauseRecord {
  torrent_id: number;
  save_path: string;
  paused_at_ms: number;
  observed_available_bytes: number;
  min_free_bytes: number;
  reason: LifecyclePauseReason;
}

export interface LifecycleStatusSnapshot {
  config: LifecycleConfig;
  paused_for_low_space: LowSpacePauseRecord[];
  tagged_unregistered: Record<string, string>;
}

export interface OrphanScanRequest {
  max_depth?: number;
  max_entries?: number;
}

export interface OrphanEntry {
  path: string;
  rel_path: string;
  root: string;
  size_bytes: number;
  modified_secs: number;
}

export interface OrphanScanReport {
  entries: OrphanEntry[];
  total_bytes: number;
  scanned_entries: number;
  skipped_symlinks: number;
  refused_symlinks: string[];
  truncated: boolean;
  confirmation_token: string;
}

export type OrphanSweepMode = "move_to_quarantine" | "delete";

export interface OrphanSweepRequest {
  mode: OrphanSweepMode;
  confirmation_token: string;
  max_depth?: number;
  max_entries?: number;
}

export interface OrphanSweepFailure {
  path: string;
  reason: string;
}

export interface OrphanSweepReport {
  mode: OrphanSweepMode;
  swept_count: number;
  reclaimed_bytes: number;
  quarantined_paths: string[];
  failed: OrphanSweepFailure[];
}

export interface ClusterSiblingSummary {
  torrent_id: number;
  name: string;
  save_path: string;
  shared_file_count: number;
  shared_bytes: number;
  same_path_overlap: boolean;
}

export interface ClusterSharedFileView {
  rel_path: string;
  device_id?: number | null;
  file_id_hex?: string | null;
  link_count: number;
  size_bytes: number;
  same_path_overlap: boolean;
  sibling_torrent_ids: number[];
}

export interface TorrentClusterView {
  torrent_id: number;
  linked_siblings: ClusterSiblingSummary[];
  shared_files: ClusterSharedFileView[];
  total_shared_bytes: number;
  has_same_path_overlap: boolean;
  device_id?: number | null;
}

export type ClusterDeleteMode = "unlink_torrent_only" | "delete_entire_cluster";

export interface ClusterRelocateRequest {
  dest: string;
  force_cross_volume_copy?: boolean;
}

export interface RelocatedMemberResult {
  torrent_id: number;
  name: string;
  old_save_path: string;
  new_save_path: string;
  was_paused: boolean;
}

export interface ClusterRelocateResponse {
  torrent_id: number;
  destination: string;
  moved_members: RelocatedMemberResult[];
  unique_identities: number;
  same_volume_linked: number;
  same_volume_renamed: number;
  cross_volume_copied: number;
  cross_volume_linked: number;
  unchanged: number;
  bytes_copied: number;
  rid: number;
}

export interface LinkedClusterConflictResponse {
  error: string;
  code: string;
  message: string;
  torrent_id: number;
  siblings: ClusterSiblingSummary[];
}

export interface RemoveTorrentResponse {
  id: number;
  removed: boolean;
  rid: number;
  delete_mode?: ClusterDeleteMode | null;
  removed_ids?: number[];
  unlinked_files?: number;
  preserved_shared_paths?: number;
}

export type UpdateInstallMethod = "standalone" | "flatpak" | "package_manager";

export interface UpdateConfig {
  auto_check_enabled: boolean;
  check_interval_hours: number;
  manifest_url?: string | null;
}

export interface UpdateConfigPatch {
  auto_check_enabled?: boolean;
  check_interval_hours?: number;
  manifest_url?: string;
  clear_manifest_url?: boolean;
}

export interface UpdateDownloadRequest {
  artifact_filename?: string;
}

export interface UpdateArtifactView {
  target: string;
  filename: string;
  sha256: string;
  size_bytes: number;
}

export interface UpdateCandidateView {
  version: string;
  tag: string;
  published_at: string;
  seq?: number | null;
  expires_at?: string | null;
  is_newer_than_current: boolean;
  signature_verified: boolean;
  manifest_sha256: string;
  recommended_artifact?: UpdateArtifactView | null;
  artifacts: UpdateArtifactView[];
}

export interface UpdateDownloadReport {
  version: string;
  tag: string;
  target: string;
  filename: string;
  sha256: string;
  size_bytes: number;
  downloaded_path: string;
  verified: boolean;
  already_downloaded: boolean;
}

export interface UpdateStatusSnapshot {
  current_version: string;
  target_triple: string;
  install_method: UpdateInstallMethod;
  package_manager_hint?: string | null;
  pinned_key_configured: boolean;
  config: UpdateConfig;
  effective_manifest_url: string;
  compartment_mode: string;
  compartment_ready: boolean;
  min_seq?: number | null;
  last_checked_unix_secs?: number | null;
  last_error?: string | null;
  candidate?: UpdateCandidateView | null;
  downloaded?: UpdateDownloadReport | null;
}
