fn main() {
    let attrs =
        tauri_build::Attributes::new().app_manifest(tauri_build::AppManifest::new().commands(&[
            "desktop_get_environment",
            "desktop_bridge_request",
            "desktop_subscribe_delta_sync",
            "desktop_unsubscribe_delta_sync",
            "desktop_resolve_stream_url",
            "desktop_pick_directory",
            "desktop_remove_approved_save_root",
            "desktop_reveal_path",
            "desktop_run_leak_self_test",
            "desktop_set_close_to_tray",
            "desktop_pick_import_source",
            "desktop_preview_migration",
            "desktop_execute_migration",
            "desktop_install_verified_update",
        ]));
    tauri_build::try_build(attrs).unwrap_or_else(|e| panic!("failed to run tauri-build: {e}"));
}
