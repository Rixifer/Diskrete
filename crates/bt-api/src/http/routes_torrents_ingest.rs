use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use bt_metainfo::{
    CreateTorrentError, CreateTorrentOptions, TorrentVersion, create_torrent_from_path,
};

use super::ApiRuntime;
use super::routes_trackers::apply_matching_tracker_policy;
use super::types::{
    ConnectionAction, CreateTorrentRequest, CreateTorrentResponse, ImportTorrentRequest,
    ImportTorrentResponse, MAX_HTTP_BODY_BYTES, ParsedHttpRequest,
};
use super::wire::{current_unix_secs, parse_json_body, write_json_response};
use crate::ApiError;
use crate::auth::{ApiAction, AuthContext, check_rbac_scope};
use crate::error::ControlError;
use crate::stream_io::StreamIo;

pub(super) async fn handle_create_torrent<S: StreamIo>(
    stream: &mut S,
    req: &ParsedHttpRequest,
    auth: &AuthContext,
    runtime: &Arc<ApiRuntime>,
) -> Result<ConnectionAction, ControlError> {
    let del_files_allowed = runtime.security.allow_standard_remote_delete_files;
    check_rbac_scope(auth.scope, ApiAction::CreateTorrent, del_files_allowed)?;
    let create_req: CreateTorrentRequest = parse_json_body(&req.body)?;
    let sanitized_source = runtime.validate_save_path(&create_req.source_path, auth.scope)?;
    let version = parse_create_format(create_req.format.as_deref())?;
    let (clean_cat, clean_tags) = if create_req.start_seeding {
        let cat = create_req
            .category
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(bt_core::sanitize_category_name)
            .transpose()?;
        let tags = bt_core::sanitize_tags(create_req.tags.clone())?;
        (cat, tags)
    } else {
        (None, std::collections::BTreeSet::new())
    };

    let _permit = Arc::clone(&runtime.create_jobs)
        .try_acquire_owned()
        .map_err(|_| ControlError::Api(ApiError::RateLimited))?;

    let opts = CreateTorrentOptions {
        version,
        piece_length: create_req.piece_length,
        is_private: create_req.is_private,
        source: create_req.source.clone(),
        name_override: create_req.name.clone(),
        tracker_tiers: create_req.tracker_tiers.clone(),
        web_seeds: create_req.web_seeds.clone(),
        comment: create_req.comment.clone(),
        created_by: if create_req.deterministic {
            None
        } else {
            Some(bt_metainfo::DEFAULT_CREATED_BY.to_owned())
        },
        creation_date: if create_req.deterministic {
            None
        } else {
            i64::try_from(current_unix_secs()).ok()
        },
        use_default_excludes: create_req.use_default_excludes,
        exclude_globs: create_req.exclude_globs.clone(),
        hash_threads: None,
        yield_between_pieces: true,
    };

    let src_clone = sanitized_source.clone();
    let created =
        tokio::task::spawn_blocking(move || create_torrent_from_path(Path::new(&src_clone), &opts))
            .await
            .map_err(|e| ControlError::Internal(format!("torrent create task failed: {e}")))?
            .map_err(map_create_torrent_error)?;

    if created.torrent_bytes.len() > MAX_HTTP_BODY_BYTES {
        return Err(ControlError::PayloadTooLarge);
    }

    let mut seeded_torrent_id = None;
    let rid = if create_req.start_seeding {
        let (seed_save_path, file_remaps) = if created.is_single_file {
            let src_p = Path::new(&sanitized_source);
            let parent = src_p
                .parent()
                .and_then(|p| p.to_str())
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    ControlError::BadRequest(
                        "single-file source has no parent directory for seeding".to_owned(),
                    )
                })?;
            let validated_parent = runtime.validate_save_path(parent, auth.scope)?;
            let mut remaps = BTreeMap::new();
            if let Some(disk_name) = src_p.file_name().and_then(|s| s.to_str())
                && let Some(first_meta_file) = created.metainfo.files.first()
                && disk_name != first_meta_file.rel_path()
            {
                let clean_remap = bt_state::sanitize_resume_remap_path(disk_name)
                    .map_err(|e| ControlError::BadRequest(format!("unsafe file remap: {e}")))?;
                remaps.insert(0, clean_remap);
            }
            (validated_parent, remaps)
        } else {
            (sanitized_source.clone(), BTreeMap::new())
        };

        if let Some(existing) = runtime
            .session
            .lookup_by_info_hashes(&created.metainfo.info_hashes)
        {
            seeded_torrent_id = Some(existing.id.0);
            runtime.snapshots.current_rid()
        } else {
            let num_pieces = u32::try_from(created.metainfo.piece_count()).map_err(|_| {
                ControlError::BadRequest("torrent piece count exceeds u32".to_owned())
            })?;
            let have_bits = all_have_bitfield_bytes(num_pieces)?;
            let tid = runtime.allocate_torrent_id(None)?;
            let mut resume = bt_state::TorrentResumeRecord::new(
                tid,
                created.metainfo.info_hashes,
                seed_save_path.clone(),
                num_pieces,
            );
            resume.have_bitfield = have_bits.clone();
            resume.paused = create_req.paused;
            resume.is_private = created.metainfo.is_private;
            resume.category.clone_from(&clean_cat);
            resume.tags = clean_tags.iter().cloned().collect();
            resume.left = 0;
            resume.file_remaps = file_remaps;

            let mut cfg = runtime.session.default_swarm_config();
            cfg.initial_paused = create_req.paused;
            cfg.initial_web_seeds_from_magnet = Some(false);
            cfg.initial_unverified_upload_bits = Some(have_bits);

            runtime
                .session
                .add_torrent_with_resume_paused(
                    tid,
                    seed_save_path.clone(),
                    created.metainfo.clone(),
                    Some(resume),
                    Vec::new(),
                    Some(cfg),
                    create_req.paused,
                )
                .await
                .map_err(|e| ControlError::Api(ApiError::Core(e)))?;

            if (clean_cat.is_some() || !clean_tags.is_empty())
                && let Err(err) = runtime.automation.record_added_metadata(
                    tid,
                    clean_cat,
                    clean_tags,
                    false,
                    &seed_save_path,
                )
            {
                let _ = runtime.session.remove_torrent(tid, false).await;
                runtime.automation.remove_torrent_metadata(tid);
                return Err(err.into());
            }
            apply_matching_tracker_policy(runtime, tid).await;
            seeded_torrent_id = Some(tid.0);
            runtime
                .snapshots
                .refresh_from_session(&runtime.session)
                .await
        }
    } else {
        runtime.snapshots.current_rid()
    };

    let format_label = match created.metainfo.version {
        TorrentVersion::V1 => "v1",
        TorrentVersion::V2 => "v2",
        TorrentVersion::Hybrid => "hybrid",
    }
    .to_owned();
    let resp = CreateTorrentResponse {
        torrent_base64: STANDARD.encode(&created.torrent_bytes),
        name: created.metainfo.name.clone(),
        format: format_label,
        info_hash_v1: created
            .metainfo
            .info_hashes
            .v1()
            .map(|h| crate::error::hex_encode(&h.0)),
        info_hash_v2: created
            .metainfo
            .info_hashes
            .v2()
            .map(|h| crate::error::hex_encode(&h.0)),
        is_single_file: created.is_single_file,
        is_private: created.metainfo.is_private,
        source: created.metainfo.source(),
        total_size: created.total_size,
        piece_length: created.piece_length,
        piece_count: created.piece_count,
        file_count: created.file_count,
        excluded_count: created.excluded_count,
        excluded_sample: created.excluded_sample,
        skipped_symlinks: created.skipped_symlinks,
        magnet_uri: sanitize_created_magnet_uri(created.magnet_uri),
        warnings: created.warnings,
        seeded_torrent_id,
        rid,
    };
    write_json_response(stream, 200, &resp, &[], false).await?;
    Ok(ConnectionAction::KeepAlive)
}

pub(super) async fn handle_import_torrent<S: StreamIo>(
    stream: &mut S,
    req: &ParsedHttpRequest,
    auth: &AuthContext,
    runtime: &Arc<ApiRuntime>,
) -> Result<ConnectionAction, ControlError> {
    let del_files_allowed = runtime.security.allow_standard_remote_delete_files;
    check_rbac_scope(auth.scope, ApiAction::AddTorrent, del_files_allowed)?;
    check_rbac_scope(auth.scope, ApiAction::ManageAutomation, del_files_allowed)?;
    let import_req: ImportTorrentRequest = parse_json_body(&req.body)?;
    let sanitized_save = runtime.validate_save_path(&import_req.save_path, auth.scope)?;
    let raw_torrent = STANDARD
        .decode(import_req.torrent_base64.trim())
        .map_err(|e| ControlError::BadRequest(format!("invalid base64 torrent: {e}")))?;
    if raw_torrent.is_empty() {
        return Err(ControlError::BadRequest(
            "torrent_base64 cannot be empty".to_owned(),
        ));
    }
    let parser = runtime.session.parser_backend();
    let mut meta = tokio::task::spawn_blocking(move || parser.parse_torrent(&raw_torrent))
        .await
        .map_err(|e| ControlError::Internal(format!("torrent parse task failed: {e}")))?
        .map_err(|e| ControlError::Api(ApiError::Core(bt_core::CoreError::from(e))))?;

    if let Some(existing) = runtime.session.lookup_by_info_hashes(&meta.info_hashes) {
        let rid = runtime.snapshots.current_rid();
        let resp = ImportTorrentResponse {
            id: existing.id.0,
            rid,
            already_exists: true,
            lazy_verify_pieces: 0,
        };
        write_json_response(stream, 200, &resp, &[], false).await?;
        return Ok(ConnectionAction::KeepAlive);
    }

    let mut clean_remaps = BTreeMap::new();
    for (idx, raw_rel) in import_req.file_remaps {
        let idx_usize = usize::try_from(idx)
            .map_err(|_| ControlError::BadRequest("file remap index out of range".to_owned()))?;
        if idx_usize >= meta.files.len() {
            return Err(ControlError::BadRequest(format!(
                "file remap index {idx} out of bounds"
            )));
        }
        let clean_rel = bt_state::sanitize_resume_remap_path(&raw_rel)
            .map_err(|e| ControlError::BadRequest(format!("unsafe file remap: {e}")))?;
        clean_remaps.insert(idx, clean_rel);
    }

    if let Some(tiers) = import_req.tracker_tiers_override {
        let mut valid_tiers = Vec::with_capacity(tiers.len());
        for tier in tiers {
            let mut clean_urls = Vec::with_capacity(tier.len());
            for raw_url in tier {
                let url = validate_tracker_override_url(&raw_url)?;
                clean_urls.push(url);
            }
            if !clean_urls.is_empty() {
                valid_tiers.push(clean_urls);
            }
        }
        if !valid_tiers.is_empty() {
            meta.tracker_tiers = valid_tiers;
        }
    }

    let clean_cat = import_req
        .category
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(bt_core::sanitize_category_name)
        .transpose()?;
    let clean_tags = bt_core::sanitize_tags(import_req.tags)?;

    let num_pieces = u32::try_from(meta.piece_count())
        .map_err(|_| ControlError::BadRequest("torrent piece count exceeds u32".to_owned()))?;
    let have_bitfield_bytes = match import_req.have_bitfield_base64.as_deref() {
        Some(b64) if !b64.trim().is_empty() => {
            let raw_bf = STANDARD.decode(b64.trim()).map_err(|e| {
                ControlError::BadRequest(format!("invalid base64 have_bitfield: {e}"))
            })?;
            let bf = bt_state::CompactBitfield::from_bytes(num_pieces, raw_bf)
                .map_err(|e| ControlError::BadRequest(format!("invalid have_bitfield: {e}")))?;
            bf.into_bytes()
        }
        _ => bt_state::CompactBitfield::new(num_pieces).into_bytes(),
    };
    let have_count = have_bitfield_bytes
        .iter()
        .fold(0_u32, |acc, &b| acc.saturating_add(b.count_ones()));
    let remaining_bytes_est = if have_count >= num_pieces {
        0
    } else {
        let est_have =
            u64::from(have_count.saturating_sub(1)).saturating_mul(u64::from(meta.piece_length));
        meta.total_size.saturating_sub(est_have)
    };

    if !import_req.paused && remaining_bytes_est > 0 {
        runtime
            .automation
            .check_pre_start_disk_space(Path::new(&sanitized_save), remaining_bytes_est)?;
    }

    let has_any_have = have_bitfield_bytes.iter().any(|&b| b != 0);
    let lazy_bits = if import_req.lazy_verify_before_upload && has_any_have {
        Some(have_bitfield_bytes.clone())
    } else {
        None
    };
    let lazy_verify_pieces = if lazy_bits.is_some() { have_count } else { 0 };

    let tid = runtime.allocate_torrent_id(None)?;
    let mut resume = bt_state::TorrentResumeRecord::new(
        tid,
        meta.info_hashes,
        sanitized_save.clone(),
        num_pieces,
    );
    resume.have_bitfield = have_bitfield_bytes;
    resume.paused = import_req.paused;
    resume.is_private = meta.is_private;
    resume.category.clone_from(&clean_cat);
    resume.tags = clean_tags.iter().cloned().collect();
    resume.uploaded_delta = import_req.uploaded_bytes;
    resume.downloaded_delta = import_req.downloaded_bytes;
    resume.left = remaining_bytes_est;
    resume.file_remaps = clean_remaps;

    let mut cfg = runtime.session.default_swarm_config();
    cfg.initial_paused = import_req.paused;
    cfg.sequential = import_req.sequential;
    cfg.initial_file_priorities = import_req.file_priorities;
    cfg.initial_web_seeds_from_magnet = Some(false);
    cfg.initial_unverified_upload_bits = lazy_bits;

    runtime
        .session
        .add_torrent_with_resume_paused(
            tid,
            sanitized_save.clone(),
            meta,
            Some(resume),
            Vec::new(),
            Some(cfg),
            import_req.paused,
        )
        .await
        .map_err(|e| ControlError::Api(ApiError::Core(e)))?;

    let auto_tmm = import_req.auto_tmm.unwrap_or(false);
    if (clean_cat.is_some() || !clean_tags.is_empty() || auto_tmm)
        && let Err(err) = runtime.automation.record_added_metadata(
            tid,
            clean_cat,
            clean_tags,
            auto_tmm,
            &sanitized_save,
        )
    {
        let _ = runtime.session.remove_torrent(tid, false).await;
        runtime.automation.remove_torrent_metadata(tid);
        return Err(err.into());
    }
    apply_matching_tracker_policy(runtime, tid).await;

    let rid = runtime
        .snapshots
        .refresh_from_session(&runtime.session)
        .await;
    let resp = ImportTorrentResponse {
        id: tid.0,
        rid,
        already_exists: false,
        lazy_verify_pieces,
    };
    write_json_response(stream, 201, &resp, &[], false).await?;
    Ok(ConnectionAction::KeepAlive)
}

fn parse_create_format(raw: Option<&str>) -> Result<TorrentVersion, ControlError> {
    let norm = raw.map(str::trim).unwrap_or("").to_ascii_lowercase();
    match norm.as_str() {
        "" | "v1" => Ok(TorrentVersion::V1),
        "v2" => Ok(TorrentVersion::V2),
        "hybrid" => Ok(TorrentVersion::Hybrid),
        _ => Err(ControlError::BadRequest(format!(
            "invalid torrent format '{norm}': expected v1, v2, or hybrid"
        ))),
    }
}

fn map_create_torrent_error(err: CreateTorrentError) -> ControlError {
    match err {
        CreateTorrentError::InvalidOption(msg) | CreateTorrentError::UnsupportedFileType(msg) => {
            ControlError::BadRequest(msg)
        }
        CreateTorrentError::EmptySource
        | CreateTorrentError::TooManyFiles { .. }
        | CreateTorrentError::TooManyPieces { .. }
        | CreateTorrentError::Metainfo(_) => ControlError::BadRequest(err.to_string()),
        CreateTorrentError::Io(io_err) => match io_err.kind() {
            std::io::ErrorKind::NotFound => {
                ControlError::BadRequest("source path does not exist".to_owned())
            }
            std::io::ErrorKind::PermissionDenied => {
                ControlError::BadRequest("permission denied reading source path".to_owned())
            }
            std::io::ErrorKind::InvalidInput => {
                ControlError::BadRequest("invalid source path".to_owned())
            }
            _ => ControlError::Internal(format!("torrent creation I/O failed: {io_err}")),
        },
        CreateTorrentError::Cancelled => {
            ControlError::BadRequest("torrent creation cancelled".to_owned())
        }
    }
}

fn all_have_bitfield_bytes(num_pieces: u32) -> Result<Vec<u8>, ControlError> {
    let byte_len = bt_state::CompactBitfield::expected_byte_len(num_pieces);
    let mut bytes = vec![0xFF_u8; byte_len];
    let rem = num_pieces % 8;
    if rem != 0
        && let Some(last) = bytes.last_mut()
    {
        let shift = 8_u32.saturating_sub(rem);
        *last = 0xFF_u8 << shift;
    }
    let bf = bt_state::CompactBitfield::from_bytes(num_pieces, bytes)
        .map_err(|e| ControlError::Internal(format!("all-have bitfield failed: {e}")))?;
    Ok(bf.into_bytes())
}

fn validate_tracker_override_url(raw: &str) -> Result<String, ControlError> {
    let url = raw.trim();
    if url.is_empty() || url.bytes().any(|b| b <= 0x20 || b == 0x7F) {
        return Err(ControlError::BadRequest(
            "tracker_tiers_override URL must not contain whitespace or control characters"
                .to_owned(),
        ));
    }
    let after_scheme = if url
        .get(..7)
        .is_some_and(|s| s.eq_ignore_ascii_case("http://"))
    {
        url.get(7..).unwrap_or("")
    } else if url
        .get(..8)
        .is_some_and(|s| s.eq_ignore_ascii_case("https://"))
    {
        url.get(8..).unwrap_or("")
    } else if url
        .get(..6)
        .is_some_and(|s| s.eq_ignore_ascii_case("udp://"))
    {
        url.get(6..).unwrap_or("")
    } else {
        return Err(ControlError::BadRequest(
            "tracker_tiers_override URL must use http://, https://, or udp://".to_owned(),
        ));
    };
    let without_frag = after_scheme.split('#').next().unwrap_or(after_scheme);
    let authority = without_frag.split(['/', '?']).next().unwrap_or("");
    let host_port = authority.rsplit_once('@').map_or(authority, |(_, hp)| hp);
    if host_port.is_empty() || bt_core::tracker_domain_from_url(url).is_none() {
        return Err(ControlError::BadRequest(
            "tracker_tiers_override URL must include a valid tracker host".to_owned(),
        ));
    }
    Ok(url.to_owned())
}

fn web_seed_looks_secret_bearing(url: &str) -> bool {
    if bt_metainfo::tracker_url_looks_passkeyed(url) {
        return true;
    }
    let trimmed = url.trim();
    let without_frag = trimmed.split('#').next().unwrap_or(trimmed);
    if let Some((_, query)) = without_frag.split_once('?') {
        for kv in query.split('&') {
            if let Some((k, v)) = kv.split_once('=')
                && !v.is_empty()
                && matches!(
                    k.to_ascii_lowercase().as_str(),
                    "sig"
                        | "signature"
                        | "x-amz-signature"
                        | "x-amz-credential"
                        | "x-amz-security-token"
                        | "bearer"
                        | "jwt"
                        | "session"
                        | "sid"
                )
            {
                return true;
            }
        }
    }
    false
}

fn sanitize_created_magnet_uri(raw: Option<String>) -> Option<String> {
    let uri = raw?;
    match bt_metainfo::parse_magnet_uri(&uri) {
        Ok(mut magnet) => {
            for tier in &mut magnet.tracker_tiers {
                tier.retain(|tr| !bt_metainfo::tracker_url_looks_passkeyed(tr));
            }
            magnet.tracker_tiers.retain(|tier| !tier.is_empty());
            magnet
                .web_seeds
                .retain(|ws| !web_seed_looks_secret_bearing(ws));
            Some(bt_metainfo::make_magnet_uri_with_options(&magnet, false))
        }
        Err(_) => Some(uri),
    }
}
