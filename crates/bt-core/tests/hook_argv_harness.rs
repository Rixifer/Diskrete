#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

//! Real-process argv-only no-shell hook command-injection test harness (`bt-core`).
//!
//! Invokes this test executable directly as the child program via [`ExternalHookRunner`] using
//! `BT_HOOK_SENTINEL_OUT` + `BT_HOOK_SENTINEL_KEY` inside [`ExternalHookConfig::env`]
//! (never calling `unsafe std::env::set_var`), verifying identical literal argv delivery on both
//! Windows (`CreateProcessW`) and Linux (`posix_spawn`/`execve`).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bt_core::{AutomationError, ExternalHookConfig, ExternalHookRunner, HookEvent, HookMetadata};

const SENTINEL_OUT_ENV: &str = "BT_HOOK_SENTINEL_OUT";
const SENTINEL_KEY_ENV: &str = "BT_HOOK_SENTINEL_KEY";
const SENTINEL_KEY_VAL: &str = "s12-argv-sentinel-value";

fn child_mode(out_path: &str) -> ExitCode {
    let key = std::env::var(SENTINEL_KEY_ENV).unwrap_or_default();
    if key != SENTINEL_KEY_VAL {
        eprintln!("missing sentinel env {SENTINEL_KEY_ENV}");
        return ExitCode::from(91);
    }

    let args: Vec<String> = std::env::args().skip(1).collect();
    if let Some(first) = args.first()
        && first == "--sleep-ms"
    {
        let ms = args
            .get(1)
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(1_000);
        std::thread::sleep(Duration::from_millis(ms));
        return ExitCode::SUCCESS;
    }
    if let Some(first) = args.first()
        && first == "--fail-exit"
    {
        eprintln!("intentional non-zero test exit");
        return ExitCode::from(42);
    }
    if let Some(first) = args.first()
        && first == "--check-env-cleared"
    {
        if std::env::var_os("CARGO_PKG_NAME").is_some()
            || std::env::var_os("CARGO_MANIFEST_DIR").is_some()
            || std::env::var_os("BT_REMOTE_BEARER_TOKEN").is_some()
        {
            eprintln!("unexpected leaked parent environment variable in hook child");
            return ExitCode::from(94);
        }
        return ExitCode::SUCCESS;
    }

    let payload = match serde_json::to_vec(&args) {
        Ok(bytes) => bytes,
        Err(err) => {
            eprintln!("json encode failed: {err}");
            return ExitCode::from(92);
        }
    };
    if let Err(err) = std::fs::write(out_path, &payload) {
        eprintln!("sentinel write failed: {err}");
        return ExitCode::from(93);
    }
    if let Some(stdout_hint) = args.first() {
        println!("captured:{stdout_hint}");
    }
    ExitCode::SUCCESS
}

fn make_temp_dir(tag: &str) -> PathBuf {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let pid = std::process::id();
    let dir = std::env::temp_dir().join(format!("bt-s12-hook-{tag}-{pid}-{nonce}"));
    if let Err(err) = std::fs::create_dir_all(&dir) {
        panic!("create temp dir '{}' failed: {err}", dir.display());
    }
    dir
}

fn remove_dir_quiet(path: &Path) {
    let _ = std::fs::remove_dir_all(path);
}

fn run_real_process_injection_suite() {
    let exe = match std::env::current_exe() {
        Ok(p) => p,
        Err(err) => panic!("current_exe failed: {err}"),
    };
    let tmp = make_temp_dir("injection");

    // 1. Hostile Windows & POSIX shell metacharacters in %N and %T delivered verbatim via argv.
    let out_file_1 = tmp.join("argv1.json");
    let pwn_sentinel = tmp.join("pwn");
    let mut env_1 = BTreeMap::new();
    env_1.insert(
        SENTINEL_OUT_ENV.to_owned(),
        out_file_1.display().to_string(),
    );
    env_1.insert(SENTINEL_KEY_ENV.to_owned(), SENTINEL_KEY_VAL.to_owned());

    let hostile_name = format!(
        "\" & calc.exe & $(touch {}) `id` %T",
        pwn_sentinel.display()
    );
    let hostile_tracker = "https://tracker.invalid/announce; rm -rf / | whoami %COMSPEC% %PATH%";
    let hostile_category = "'single' \"double\" trailing\\\"\\\\";
    let hostile_tags = "line1\r\nline2,日本語🔥\u{202E}";

    let cfg_1 = ExternalHookConfig {
        event: HookEvent::TorrentCompleted,
        program: exe.clone(),
        args: vec![
            "--name".to_owned(),
            "%N".to_owned(),
            "--tracker={tracker}".to_owned(),
            "%L".to_owned(),
            "%G".to_owned(),
            "--size=%Z".to_owned(),
            "%I".to_owned(),
            "%J".to_owned(),
            "%F".to_owned(),
        ],
        allow_script_wrappers: false,
        allow_leading_dash_args: false,
        timeout_ms: 5_000,
        env: env_1,
    };

    let meta_1 = HookMetadata {
        name: hostile_name.clone(),
        tracker: hostile_tracker.to_owned(),
        save_path: tmp.join("save space & (parens)").display().to_string(),
        info_hash_v1: "0123456789abcdef0123456789abcdef01234567".to_owned(),
        info_hash_v2: "fedcba9876543210".to_owned(),
        category: hostile_category.to_owned(),
        tags: hostile_tags.to_owned(),
        total_size: 9_876_543,
    };

    let res_1 = match ExternalHookRunner::run_sync(&cfg_1, &meta_1) {
        Ok(r) => r,
        Err(err) => panic!("real child hook execution 1 failed: {err}"),
    };
    assert_eq!(res_1.exit_code, Some(0));
    assert!(
        res_1.stdout.contains("captured:--name"),
        "expected stdout from real child process, got '{}'",
        res_1.stdout
    );
    assert!(
        !pwn_sentinel.exists(),
        "shell command substitution executed unexpectedly and created pwn file"
    );

    let recorded_bytes = match std::fs::read(&out_file_1) {
        Ok(b) => b,
        Err(err) => panic!("failed to read sentinel argv output: {err}"),
    };
    let recorded_argv: Vec<String> = match serde_json::from_slice(&recorded_bytes) {
        Ok(v) => v,
        Err(err) => panic!("failed to decode recorded argv JSON: {err}"),
    };

    let expected_argv = vec![
        "--name".to_owned(),
        // %N had trailing "%T" which must NOT be re-expanded into tracker URL (single-pass)!
        hostile_name,
        format!("--tracker={hostile_tracker}"),
        hostile_category.to_owned(),
        hostile_tags.to_owned(),
        "--size=9876543".to_owned(),
        meta_1.info_hash_v1,
        meta_1.info_hash_v2,
        meta_1.save_path,
    ];
    assert_eq!(
        recorded_argv, expected_argv,
        "child process argv diverged from literal split arguments"
    );

    // 2. Embedded NUL byte in metadata must fail closed before process spawn.
    let bad_meta = HookMetadata {
        name: "bad\0name".to_owned(),
        ..HookMetadata::default()
    };
    let nul_err = ExternalHookRunner::run_sync(&cfg_1, &bad_meta);
    assert!(
        matches!(nul_err, Err(AutomationError::InvalidHookArgument(_))),
        "expected InvalidHookArgument on embedded NUL, got {nul_err:?}"
    );

    // 3. Shell & script wrappers refused by default on all OS platforms.
    let refused_programs = [
        "sh",
        "/bin/sh",
        "bash",
        "/usr/bin/zsh",
        "cmd",
        "cmd.exe",
        "cmd.exe. ",
        "C:\\Windows\\System32\\cmd.exe",
        "powershell",
        "powershell.",
        "powershell.exe",
        "pwsh",
        "wscript",
        "wscript.exe",
        "cscript.exe",
        "mshta.exe",
        "env",
        "python",
        "python3",
        "perl",
        "ruby",
        "node",
        "rundll32.exe",
        "regsvr32.exe",
        "wmic.exe",
        "certutil.exe",
        "hook.bat",
        "hook.cmd",
        "hook.ps1",
        "hook.vbs",
        "hook.js",
        "hook.wsf",
    ];
    for prog in refused_programs {
        let cfg = ExternalHookConfig {
            event: HookEvent::TorrentAdded,
            program: PathBuf::from(prog),
            args: vec!["%N".to_owned()],
            allow_script_wrappers: false,
            allow_leading_dash_args: false,
            timeout_ms: 1_000,
            env: BTreeMap::new(),
        };
        let err = ExternalHookRunner::validate_config(&cfg);
        assert!(
            matches!(err, Err(AutomationError::ScriptWrapperRefused { .. })),
            "wrapper '{prog}' must be refused by default, got {err:?}"
        );
    }

    // L2: standalone substituted arguments starting with `-` must be rejected by default.
    let dash_meta = HookMetadata {
        name: "--delete-all".to_owned(),
        ..HookMetadata::default()
    };
    assert!(
        matches!(
            ExternalHookRunner::resolve_argv(&cfg_1, &dash_meta),
            Err(AutomationError::InvalidHookArgument(_))
        ),
        "substituted leading '-' arg must be rejected when allow_leading_dash_args=false"
    );
    let dash_allowed_cfg = ExternalHookConfig {
        allow_leading_dash_args: true,
        ..cfg_1.clone()
    };
    assert!(ExternalHookRunner::resolve_argv(&dash_allowed_cfg, &dash_meta).is_ok());

    // L2: environment isolation - secret vars (e.g. BT_REMOTE_BEARER_TOKEN) not explicitly in `cfg.env`
    // must NOT be inherited into child argv/env. Look for explicit cfg.env delivery + cleared leak.
    let env_probe_cfg = ExternalHookConfig {
        event: HookEvent::TorrentAdded,
        program: exe.clone(),
        args: vec!["--check-env-cleared".to_owned()],
        allow_script_wrappers: false,
        allow_leading_dash_args: false,
        timeout_ms: 5_000,
        env: env_1_clone(&out_file_1),
    };
    fn env_1_clone(out_p: &Path) -> BTreeMap<String, String> {
        let mut m = BTreeMap::new();
        m.insert(SENTINEL_OUT_ENV.to_owned(), out_p.display().to_string());
        m.insert(SENTINEL_KEY_ENV.to_owned(), SENTINEL_KEY_VAL.to_owned());
        m
    }
    let env_probe_res = ExternalHookRunner::run_sync(&env_probe_cfg, &HookMetadata::default());
    assert!(
        env_probe_res.is_ok(),
        "env isolation check failed: {env_probe_res:?}"
    );

    // Explicitly opting into `allow_script_wrappers: true` allows validation (still argv-only).
    let opt_in_cfg = ExternalHookConfig {
        event: HookEvent::TorrentAdded,
        program: PathBuf::from("hook.ps1"),
        args: vec!["%N".to_owned()],
        allow_script_wrappers: true,
        allow_leading_dash_args: false,
        timeout_ms: 1_000,
        env: BTreeMap::new(),
    };
    assert!(ExternalHookRunner::validate_config(&opt_in_cfg).is_ok());

    // 4. Timeout enforcement kills stuck child process cleanly.
    let mut env_timeout = BTreeMap::new();
    env_timeout.insert(
        SENTINEL_OUT_ENV.to_owned(),
        out_file_1.display().to_string(),
    );
    env_timeout.insert(SENTINEL_KEY_ENV.to_owned(), SENTINEL_KEY_VAL.to_owned());
    let timeout_cfg = ExternalHookConfig {
        event: HookEvent::TorrentAdded,
        program: exe.clone(),
        args: vec!["--sleep-ms".to_owned(), "3000".to_owned()],
        allow_script_wrappers: false,
        allow_leading_dash_args: false,
        timeout_ms: 120,
        env: env_timeout.clone(),
    };
    let timeout_res = ExternalHookRunner::run_sync(&timeout_cfg, &HookMetadata::default());
    assert!(
        matches!(timeout_res, Err(AutomationError::HookTimedOut { .. })),
        "expected HookTimedOut on stuck child, got {timeout_res:?}"
    );

    // 5. Non-zero exit code reported faithfully.
    let fail_cfg = ExternalHookConfig {
        event: HookEvent::TorrentAdded,
        program: exe,
        args: vec!["--fail-exit".to_owned()],
        allow_script_wrappers: false,
        allow_leading_dash_args: false,
        timeout_ms: 5_000,
        env: env_timeout,
    };
    let fail_res = ExternalHookRunner::run_sync(&fail_cfg, &HookMetadata::default());
    assert!(
        matches!(
            fail_res,
            Err(AutomationError::HookFailed {
                exit_code: Some(42),
                ..
            })
        ),
        "expected HookFailed exit_code=42, got {fail_res:?}"
    );

    remove_dir_quiet(&tmp);
}

fn main() -> ExitCode {
    if let Some(out_os) = std::env::var_os(SENTINEL_OUT_ENV) {
        let out_str = out_os.to_string_lossy().into_owned();
        return child_mode(&out_str);
    }

    if std::env::args().any(|a| a == "--list") {
        println!("argv_injection_and_wrapper_refusal_real_process: test");
        return ExitCode::SUCCESS;
    }

    run_real_process_injection_suite();
    println!("\nrunning 1 test");
    println!("test argv_injection_and_wrapper_refusal_real_process ... ok");
    println!("\ntest result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out");
    ExitCode::SUCCESS
}
