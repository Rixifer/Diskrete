use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde::{Deserialize, Serialize};

use super::{AutomationError, DEFAULT_HOOK_TIMEOUT_MS};
use crate::exec_launcher::{DirectExecRunner, ExecError, ExecRequest, ExecRunner};

// ============================================================================
// 6. Argv-Only No-Shell External Hooks (`ExternalHookRunner`)
// ============================================================================

/// Lifecycle event triggering configured external argv-only hooks.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HookEvent {
    TorrentAdded,
    TorrentCompleted,
    TorrentRemoved,
    MetadataReceived,
}

const fn default_hook_timeout_ms() -> u64 {
    DEFAULT_HOOK_TIMEOUT_MS
}

/// Configuration for an argv-only no-shell external command hook.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExternalHookConfig {
    pub event: HookEvent,
    pub program: PathBuf,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub allow_script_wrappers: bool,
    #[serde(default)]
    pub allow_leading_dash_args: bool,
    #[serde(default = "default_hook_timeout_ms")]
    pub timeout_ms: u64,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub env: BTreeMap<String, String>,
}

/// Metadata substituted per-argument after argv splitting.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HookMetadata {
    pub name: String,
    pub tracker: String,
    pub save_path: String,
    pub info_hash_v1: String,
    pub info_hash_v2: String,
    pub category: String,
    pub tags: String,
    pub total_size: u64,
}

/// Result captured from executing a direct OS child process hook.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HookExecutionResult {
    pub exit_code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
}

/// Direct argv-only external hook runner (`posix_spawn`/`execve` on POSIX; `CreateProcessW` on Windows).
///
/// Never invokes `/bin/sh -c`, `cmd.exe /C`, or `powershell -Command`.
pub struct ExternalHookRunner;

const REFUSED_SHELL_BASENAMES: &[&str] = &[
    "sh",
    "bash",
    "zsh",
    "dash",
    "fish",
    "ksh",
    "cmd",
    "cmd.exe",
    "powershell",
    "powershell.exe",
    "pwsh",
    "pwsh.exe",
    "wscript",
    "wscript.exe",
    "cscript",
    "cscript.exe",
    "mshta",
    "mshta.exe",
    "env",
    "python",
    "python.exe",
    "python3",
    "python3.exe",
    "perl",
    "perl.exe",
    "ruby",
    "ruby.exe",
    "node",
    "node.exe",
    "rundll32",
    "rundll32.exe",
    "regsvr32",
    "regsvr32.exe",
    "wmic",
    "wmic.exe",
    "certutil",
    "certutil.exe",
];

const REFUSED_WRAPPER_EXTENSIONS: &[&str] = &[
    "bat", "cmd", "com", "vbs", "vbe", "ps1", "hta", "js", "jse", "wsf",
];

const DANGEROUS_HOOK_ENV_VARS: &[&str] = &[
    "LD_PRELOAD",
    "LD_LIBRARY_PATH",
    "LD_AUDIT",
    "LD_DEBUG",
    "LD_DYNAMIC_WEAK",
    "LD_SHOW_AUXV",
    "DYLD_INSERT_LIBRARIES",
    "DYLD_LIBRARY_PATH",
    "DYLD_FRAMEWORK_PATH",
    "DYLD_FALLBACK_LIBRARY_PATH",
    "DYLD_FALLBACK_FRAMEWORK_PATH",
    "PATH",
    "PATHEXT",
    "COMSPEC",
    "IFS",
    "ENV",
    "BASH_ENV",
    "PROMPT_COMMAND",
    "PS4",
    "CDPATH",
    "GLOBIGNORE",
    "SHELLOPTS",
    "BASHOPTS",
    "PYTHONSTARTUP",
    "PYTHONPATH",
    "PYTHONHOME",
    "PYTHONUSERBASE",
    "NODE_OPTIONS",
    "NODE_PATH",
    "PERL5OPT",
    "PERL5LIB",
    "PERLLIB",
    "RUBYOPT",
    "RUBYLIB",
    "JAVA_TOOL_OPTIONS",
    "_JAVA_OPTIONS",
    "JDK_JAVA_OPTIONS",
    "COR_ENABLE_PROFILING",
    "COR_PROFILER",
    "COR_PROFILER_PATH",
    "CORECLR_ENABLE_PROFILING",
    "CORECLR_PROFILER",
    "CORECLR_PROFILER_PATH",
];

const INTERPRETER_FAMILY_PREFIXES: &[&str] = &[
    "python",
    "perl",
    "ruby",
    "node",
    "nodejs",
    "php",
    "powershell",
    "pwsh",
    "wsl",
    "lua",
    "tclsh",
    "wish",
    "busybox",
    "toybox",
    "script",
];

pub(crate) fn is_dangerous_hook_env_key(key: &str) -> bool {
    let trimmed = key.trim();
    DANGEROUS_HOOK_ENV_VARS
        .iter()
        .any(|blocked| trimmed.eq_ignore_ascii_case(blocked))
}

impl ExternalHookRunner {
    /// Validates `cfg`, rejecting embedded NULs, dangerous loader/PATH env overrides,
    /// and refusing shell/script wrappers unless `cfg.allow_script_wrappers == true`.
    pub fn validate_config(cfg: &ExternalHookConfig) -> Result<(), AutomationError> {
        let prog_str = cfg.program.to_string_lossy();
        if prog_str.trim().is_empty() || prog_str.contains('\0') {
            return Err(AutomationError::InvalidHookArgument(
                "hook program path cannot be empty or contain NUL".to_owned(),
            ));
        }
        for arg in &cfg.args {
            if arg.contains('\0') {
                return Err(AutomationError::InvalidHookArgument(
                    "hook arg template contains embedded NUL".to_owned(),
                ));
            }
        }
        for (k, v) in &cfg.env {
            if k.is_empty() || k.contains(['\0', '=']) || v.contains('\0') {
                return Err(AutomationError::InvalidHookArgument(format!(
                    "invalid hook env entry '{k}'"
                )));
            }
            if is_dangerous_hook_env_key(k) {
                return Err(AutomationError::InvalidHookArgument(format!(
                    "hook env override '{k}' is forbidden for security"
                )));
            }
        }

        if !cfg.allow_script_wrappers && is_shell_or_script_wrapper(&cfg.program) {
            return Err(AutomationError::ScriptWrapperRefused {
                program: prog_str.into_owned(),
            });
        }
        Ok(())
    }

    /// Substitutes placeholders (`%N`/`{name}`, `%T`/`{tracker}`, `%F`/`{save_path}`,
    /// `%I`/`{info_hash_v1}`, `%J`/`{info_hash_v2}`, `%L`/`{category}`, `%G`/`{tags}`,
    /// `%Z`/`{total_size}`) per-argument in a single non-reentrant pass and rejects embedded `\0`.
    pub fn resolve_argv(
        cfg: &ExternalHookConfig,
        meta: &HookMetadata,
    ) -> Result<Vec<String>, AutomationError> {
        Self::validate_config(cfg)?;
        let size_str = meta.total_size.to_string();
        let mut resolved = Vec::with_capacity(cfg.args.len());
        for template in &cfg.args {
            let arg = substitute_hook_placeholders(template, meta, &size_str);
            if arg.contains('\0') {
                return Err(AutomationError::InvalidHookArgument(
                    "resolved hook argument contains embedded NUL byte".to_owned(),
                ));
            }
            if !cfg.allow_leading_dash_args && !template.starts_with('-') && arg.starts_with('-') {
                return Err(AutomationError::InvalidHookArgument(
                    "substituted hook argument begins with '-' (blocked when allow_leading_dash_args=false)"
                        .to_owned(),
                ));
            }
            resolved.push(arg);
        }
        Ok(resolved)
    }

    /// Spawns the configured hook executable synchronously through [`DirectExecRunner`]
    /// (argv-only, isolated env, process-group confinement, and `timeout_ms`).
    pub fn run_sync(
        cfg: &ExternalHookConfig,
        meta: &HookMetadata,
    ) -> Result<HookExecutionResult, AutomationError> {
        Self::run_sync_with_runner(cfg, meta, &DirectExecRunner)
    }

    /// Spawns the configured hook executable synchronously through `runner`.
    pub fn run_sync_with_runner(
        cfg: &ExternalHookConfig,
        meta: &HookMetadata,
        runner: &dyn ExecRunner,
    ) -> Result<HookExecutionResult, AutomationError> {
        let resolved_argv = Self::resolve_argv(cfg, meta)?;
        let program_display = cfg.program.display().to_string();
        let timeout_ms = if cfg.timeout_ms == 0 {
            DEFAULT_HOOK_TIMEOUT_MS
        } else {
            cfg.timeout_ms
        };
        let env_allowlist: Vec<(String, String)> = cfg
            .env
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        let req = ExecRequest {
            program: cfg.program.clone(),
            argv: resolved_argv,
            cwd: None,
            allow_script_wrappers: cfg.allow_script_wrappers,
            env_allowlist,
            timeout_ms,
            max_stdout_bytes: 64 * 1024,
            max_stderr_bytes: 64 * 1024,
        };

        let res = runner.run(&req).map_err(|err| match err {
            ExecError::ScriptWrapperRefused { program } => {
                AutomationError::ScriptWrapperRefused { program }
            }
            ExecError::InvalidRequest(msg) => AutomationError::InvalidHookArgument(msg),
            ExecError::SpawnFailed { program, message } => {
                AutomationError::HookSpawnFailed { program, message }
            }
            ExecError::WorkerError(message) => AutomationError::HookSpawnFailed {
                program: program_display.clone(),
                message,
            },
        })?;

        if res.timed_out {
            return Err(AutomationError::HookTimedOut {
                program: program_display,
                timeout_ms,
            });
        }
        let stdout = String::from_utf8_lossy(&res.stdout).into_owned();
        let stderr = String::from_utf8_lossy(&res.stderr).into_owned();
        if res.exit_code != Some(0) {
            return Err(AutomationError::HookFailed {
                program: program_display,
                exit_code: res.exit_code,
                stderr,
            });
        }
        Ok(HookExecutionResult {
            exit_code: res.exit_code,
            stdout,
            stderr,
        })
    }

    /// Executes [`Self::run_sync`] off the Tokio async reactor via `spawn_blocking`.
    pub async fn run(
        cfg: ExternalHookConfig,
        meta: HookMetadata,
    ) -> Result<HookExecutionResult, AutomationError> {
        Self::run_with_runner(cfg, meta, Arc::new(DirectExecRunner)).await
    }

    /// Executes [`Self::run_sync_with_runner`] off the Tokio async reactor via `spawn_blocking`.
    pub async fn run_with_runner(
        cfg: ExternalHookConfig,
        meta: HookMetadata,
        runner: Arc<dyn ExecRunner>,
    ) -> Result<HookExecutionResult, AutomationError> {
        tokio::task::spawn_blocking(move || Self::run_sync_with_runner(&cfg, &meta, &*runner))
            .await
            .map_err(|err| AutomationError::HookSpawnFailed {
                program: "<join>".to_owned(),
                message: err.to_string(),
            })?
    }
}

pub(crate) fn is_shell_or_script_wrapper(program: &Path) -> bool {
    let raw_name = program
        .to_string_lossy()
        .rsplit(['/', '\\'])
        .next()
        .map(str::trim)
        .map(|s| s.trim_end_matches(['.', ' ']))
        .unwrap_or("")
        .to_ascii_lowercase();
    if raw_name.is_empty() {
        return true;
    }
    if REFUSED_SHELL_BASENAMES.contains(&raw_name.as_str()) {
        return true;
    }
    let stem = raw_name
        .rsplit_once('.')
        .map(|(s, ext)| {
            let trimmed_ext = ext.trim();
            if REFUSED_WRAPPER_EXTENSIONS.contains(&trimmed_ext) || trimmed_ext == "exe" {
                s
            } else {
                raw_name.as_str()
            }
        })
        .unwrap_or(raw_name.as_str());
    if REFUSED_SHELL_BASENAMES.contains(&stem) {
        return true;
    }
    if let Some((_, ext)) = raw_name.rsplit_once('.') {
        let lower_ext = ext.trim();
        if REFUSED_WRAPPER_EXTENSIONS.contains(&lower_ext) {
            return true;
        }
    }
    if matches!(stem, "py" | "pyw")
        || (stem.starts_with("py") && stem.as_bytes().get(2).is_some_and(u8::is_ascii_digit))
    {
        return true;
    }
    INTERPRETER_FAMILY_PREFIXES.iter().any(|&prefix| {
        stem == prefix
            || (stem.starts_with(prefix)
                && stem
                    .as_bytes()
                    .get(prefix.len())
                    .is_some_and(|b| b.is_ascii_digit() || matches!(b, b'w' | b'-' | b'_' | b'.')))
    })
}

fn substitute_hook_placeholders(template: &str, meta: &HookMetadata, size_str: &str) -> String {
    const TOKENS: &[(&str, usize)] = &[
        ("%N", 0),
        ("{name}", 0),
        ("%T", 1),
        ("{tracker}", 1),
        ("%F", 2),
        ("{save_path}", 2),
        ("%I", 3),
        ("{info_hash_v1}", 3),
        ("%J", 4),
        ("{info_hash_v2}", 4),
        ("%L", 5),
        ("{category}", 5),
        ("%G", 6),
        ("{tags}", 6),
        ("%Z", 7),
        ("{total_size}", 7),
    ];

    let mut out = String::with_capacity(template.len());
    let mut idx = 0_usize;
    while idx < template.len() {
        let rest = template.get(idx..).unwrap_or("");
        let mut matched = None;
        for &(pat, kind) in TOKENS {
            if rest.starts_with(pat) {
                matched = Some((pat.len(), kind));
                break;
            }
        }
        if let Some((pat_len, kind)) = matched {
            let val = match kind {
                0 => meta.name.as_str(),
                1 => meta.tracker.as_str(),
                2 => meta.save_path.as_str(),
                3 => meta.info_hash_v1.as_str(),
                4 => meta.info_hash_v2.as_str(),
                5 => meta.category.as_str(),
                6 => meta.tags.as_str(),
                _ => size_str,
            };
            out.push_str(val);
            idx = idx.saturating_add(pat_len);
        } else if let Some(ch) = rest.chars().next() {
            out.push(ch);
            idx = idx.saturating_add(ch.len_utf8());
        } else {
            break;
        }
    }
    out
}
