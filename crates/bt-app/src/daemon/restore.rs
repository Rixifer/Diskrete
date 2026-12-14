use zeroize::Zeroizing;

/// What the vault holds under `"torrent_trackers:{id}"` for a torrent being restored.
enum RestoredTorrentSecret {
    /// No vault row at all: only then may v0.1.0-era plaintext `tracker_tiers` / `web_seeds`
    /// still present in the `"torrent_extras:{id}"` record be used.
    Absent,
    /// A current versioned payload; applied only if bound to the restored torrent's info-hash.
    Record(bt_core::swarm::TorrentSecretsRecord),
    /// A row that is not a current info-hash-bound payload (e.g. a legacy bare tier array).
    /// Nothing proves which torrent it belongs to, so it is ignored and deleted with no plaintext
    /// fallback.
    Unbound,
    /// The row exists but could not be read or decrypted.
    Unreadable(String),
}

async fn load_restored_torrent_secret(
    state: &dyn bt_state::StateStore,
    tid: bt_metainfo::TorrentId,
) -> RestoredTorrentSecret {
    if state.is_ephemeral() {
        return RestoredTorrentSecret::Absent;
    }
    match state
        .load_secret(&format!("torrent_trackers:{}", tid.0))
        .await
    {
        Ok(None) => RestoredTorrentSecret::Absent,
        Ok(Some(bytes)) => {
            let bytes = Zeroizing::new(bytes);
            bt_core::swarm::TorrentSecretsRecord::decode(&bytes).map_or(
                RestoredTorrentSecret::Unbound,
                RestoredTorrentSecret::Record,
            )
        }
        Err(err) => RestoredTorrentSecret::Unreadable(err.to_string()),
    }
}

/// Returns `(tracker_tiers, web_seeds, vault_authoritative)` to graft onto a restored torrent
/// identified by `info_hashes`. When `vault_authoritative` is `true`, the returned lists are
/// authoritative and MUST replace any legacy plaintext/inline `tr=`/`ws=` parameters (even when
/// empty). Only when no vault row exists (`Absent`) may legacy extras / inline parameters apply.
async fn resolve_restored_torrent_secret(
    state: &dyn bt_state::StateStore,
    tid: bt_metainfo::TorrentId,
    info_hashes: &bt_metainfo::InfoHashSet,
    stored: RestoredTorrentSecret,
    extras: Option<&bt_core::TorrentExtrasRecord>,
) -> (Vec<Vec<String>>, Vec<String>, bool) {
    match stored {
        RestoredTorrentSecret::Absent => extras.map_or_else(
            || (Vec::new(), Vec::new(), false),
            |ex| (ex.tracker_tiers.clone(), ex.web_seeds.clone(), false),
        ),
        RestoredTorrentSecret::Record(rec) if rec.is_bound_to(info_hashes) => {
            (rec.tracker_tiers, rec.web_seeds, true)
        }
        RestoredTorrentSecret::Record(_) | RestoredTorrentSecret::Unbound => {
            let _ = state
                .delete_secret(&format!("torrent_trackers:{}", tid.0))
                .await;
            (Vec::new(), Vec::new(), true)
        }
        RestoredTorrentSecret::Unreadable(_) => (Vec::new(), Vec::new(), true),
    }
}

pub(super) async fn restore_persisted_torrents(
    session: &bt_core::SessionHandle,
    state: &dyn bt_state::StateStore,
    logger: Option<&crate::debug_log::DebugLogController>,
) -> Vec<(
    bt_metainfo::TorrentId,
    Option<String>,
    std::collections::BTreeSet<String>,
    String,
)> {
    let Ok((records, quarantined)) = state.load_healthy_torrents().await else {
        return Vec::new();
    };
    let _ = quarantined.len();
    let mut restored = Vec::new();
    let mut migrated_legacy_plaintext = false;
    for mut rec in records {
        let tid = rec.id;
        let save_path = rec.save_path.clone();
        let mut category = rec.category.clone();
        let mut tags: std::collections::BTreeSet<String> = rec.tags.iter().cloned().collect();
        let mount_err = bt_state::verify_torrent_mount_guard(&rec).err();
        if mount_err.is_some() {
            rec.paused = true;
        }
        let paused = rec.paused;
        let extras_key = format!("torrent_extras:{}", tid.0);
        let extras = match state.load_meta(&extras_key).await {
            Ok(Some(bytes)) => serde_json::from_slice::<bt_core::TorrentExtrasRecord>(&bytes).ok(),
            _ => None,
        };

        let mut cfg = session.default_swarm_config();
        if let Some(ref ex) = extras {
            cfg.initial_final_save_path.clone_from(&ex.final_save_path);
            cfg.initial_quarantine_reason
                .clone_from(&ex.quarantine_reason);
            cfg.initial_awaiting_file_selection = ex.awaiting_file_selection;
            cfg.pause_on_metadata = ex.pause_on_metadata;
            // `None` (legacy records without origin metadata) keeps the restrictive default: web
            // seeds of unknown origin are treated as magnet-supplied.
            cfg.initial_web_seeds_from_magnet = ex.web_seeds_from_magnet;
            cfg.initial_unverified_upload_bits
                .clone_from(&ex.unverified_upload_bits);
            if !ex.file_priorities.is_empty() {
                cfg.initial_file_priorities = Some(ex.file_priorities.clone());
            }
        }
        if let Some(ref err) = mount_err {
            cfg.initial_paused = true;
            if cfg.initial_quarantine_reason.is_none() {
                cfg.initial_quarantine_reason = Some(format!("MissingFiles: {err}"));
            }
        } else if cfg
            .initial_quarantine_reason
            .as_deref()
            .is_some_and(|r| r.starts_with("MissingFiles:"))
        {
            cfg.initial_quarantine_reason = None;
        }

        let stored_secret = load_restored_torrent_secret(state, tid).await;
        if let RestoredTorrentSecret::Unreadable(ref why) = stored_secret {
            // SECURITY: Fail closed: an unreadable tracker / web-seed secret never falls back to
            // plaintext legacy tiers. The torrent comes back paused and visibly flagged instead.
            cfg.initial_paused = true;
            if cfg.initial_quarantine_reason.is_none() {
                cfg.initial_quarantine_reason = Some(format!(
                    "VaultError: stored tracker/web-seed secret is unreadable ({why}); trackers and web seeds were not restored"
                ));
            }
        }
        let secret_unreadable = matches!(stored_secret, RestoredTorrentSecret::Unreadable(_));

        let raw_blob = state
            .load_meta(&format!("torrent_info:{}", tid.0))
            .await
            .ok()
            .flatten();
        let initial_paused = paused || mount_err.is_some() || secret_unreadable;
        let added = if let Some(raw) = raw_blob
            .as_deref()
            .or_else(|| extras.as_ref().and_then(|e| e.raw_info_bytes.as_deref()))
        {
            match bt_metainfo::parse_info_bytes(raw) {
                Ok(mut meta) => {
                    let (tiers, web_seeds, vault_authoritative) = resolve_restored_torrent_secret(
                        state,
                        tid,
                        &meta.info_hashes,
                        stored_secret,
                        extras.as_ref(),
                    )
                    .await;
                    if vault_authoritative || !tiers.is_empty() {
                        meta.tracker_tiers = tiers;
                    }
                    if vault_authoritative || !web_seeds.is_empty() {
                        meta.web_seeds = web_seeds;
                    }
                    if let Some(ref ex) = extras
                        && !ex.piece_layers.is_empty()
                    {
                        meta.piece_layers = ex
                            .piece_layers
                            .iter()
                            .map(|(root, layer)| (*root, layer.clone()))
                            .collect();
                    }
                    let resume_opt = if rec.info_hashes == meta.info_hashes {
                        Some(rec)
                    } else {
                        // SECURITY: Never apply a stale or cross-torrent piece bitfield onto a
                        // different torrent reusing the same numeric ID.
                        let warn = format!(
                            "ignoring mismatched resume record on restore for torrent id={}",
                            tid.0
                        );
                        eprintln!("diskreted warning: {warn}");
                        if let Some(log) = logger {
                            log.log("restore", &warn);
                        }
                        category = None;
                        tags.clear();
                        let _ = state.remove_torrent(tid).await;
                        None
                    };
                    let effective_initial_paused = if resume_opt.is_some() {
                        initial_paused
                    } else {
                        mount_err.is_some() || secret_unreadable
                    };
                    session
                        .add_torrent_with_resume_paused(
                            tid,
                            save_path.clone(),
                            meta,
                            resume_opt,
                            Vec::new(),
                            Some(cfg),
                            effective_initial_paused,
                        )
                        .await
                        .is_ok()
                }
                Err(_) => false,
            }
        } else if let Some(uri) = extras.as_ref().and_then(|e| e.magnet_uri.as_deref()) {
            match bt_metainfo::parse_magnet_uri(uri) {
                Ok(mut magnet) => {
                    let resume_matches = rec.info_hashes == magnet.info_hashes;
                    let effective_initial_paused = if resume_matches {
                        initial_paused
                    } else {
                        let warn = format!(
                            "ignoring mismatched magnet resume record on restore for torrent id={}",
                            tid.0
                        );
                        eprintln!("diskreted warning: {warn}");
                        if let Some(log) = logger {
                            log.log("restore", &warn);
                        }
                        category = None;
                        tags.clear();
                        let _ = state.remove_torrent(tid).await;
                        mount_err.is_some() || secret_unreadable
                    };
                    if !resume_matches || secret_unreadable {
                        // Legacy records may still carry inline `tr=` / `ws=` parameters; strip
                        // them on unreadable secrets or mismatched resume records.
                        magnet.tracker_tiers.clear();
                        magnet.web_seeds.clear();
                    }
                    let (tiers, web_seeds, vault_authoritative) = resolve_restored_torrent_secret(
                        state,
                        tid,
                        &magnet.info_hashes,
                        stored_secret,
                        if resume_matches {
                            extras.as_ref()
                        } else {
                            None
                        },
                    )
                    .await;
                    if !resume_matches || secret_unreadable {
                        magnet.tracker_tiers.clear();
                        magnet.web_seeds.clear();
                    } else if vault_authoritative {
                        // Vault records (including empty/unbound/cleared overrides) are
                        // authoritative over inline magnet `tr=` / `ws=` parameters.
                        magnet.tracker_tiers = tiers;
                        magnet.web_seeds = web_seeds;
                    } else {
                        if !tiers.is_empty() {
                            magnet.tracker_tiers = tiers;
                        }
                        if !web_seeds.is_empty() {
                            magnet.web_seeds = web_seeds;
                        }
                    }
                    session
                        .add_magnet_paused(
                            tid,
                            save_path.clone(),
                            magnet,
                            Some(cfg),
                            effective_initial_paused,
                        )
                        .await
                        .is_ok()
                }
                Err(_) => false,
            }
        } else {
            false
        };

        if added {
            if !state.is_ephemeral()
                && extras.as_ref().is_some_and(|ex| {
                    !ex.tracker_tiers.is_empty()
                        || !ex.web_seeds.is_empty()
                        || ex
                            .magnet_uri
                            .as_deref()
                            .is_some_and(|u| u.contains("tr=") || u.contains("ws="))
                })
            {
                migrated_legacy_plaintext = true;
            }
            restored.push((tid, category, tags, save_path));
        }
    }
    if migrated_legacy_plaintext {
        session.flush_pending_state_ops().await;
    }
    restored
}
