//! Platform-agnostic OS process sandboxing policy, tier telemetry, and child
//! confinement entrypoints (`bt-sys::sandbox`).

use std::fmt;
use std::io;
use std::path::PathBuf;
use std::process::{Child, Command, ExitStatus};

/// Security boundary role assigned to a sandboxed Diskrete process.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SandboxRole {
    /// Ephemeral pure-memory parser worker (no network, no child exec, minimal syscalls).
    ParserWorker,
    /// Dedicated hook/process launcher permitted to spawn configured child executables.
    ExecLauncher,
    /// Core BitTorrent engine process (scoped data/download paths, no child exec).
    Engine,
    /// Top-level coordinator/UI supervisor managing worker lifecycles.
    Supervisor,
}

impl SandboxRole {
    /// Returns a stable snake_case identifier suitable for diagnostics and JSON views.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ParserWorker => "parser_worker",
            Self::ExecLauncher => "exec_launcher",
            Self::Engine => "engine",
            Self::Supervisor => "supervisor",
        }
    }
}

impl fmt::Display for SandboxRole {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Achieved OS confinement strength reported after applying a [`SandboxPolicy`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SandboxTier {
    /// All mandatory OS confinement primitives for the role are active.
    Enforced,
    /// Primary confinement is active, though an optional layer (e.g., Landlock or LPAC) fell back.
    BestEffort,
    /// Kernel or host session lacks confinement primitives; process continues only if `!fail_closed`.
    Degraded,
}

impl SandboxTier {
    /// Returns a stable snake_case label suitable for telemetry and status responses.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Enforced => "enforced",
            Self::BestEffort => "best_effort",
            Self::Degraded => "degraded",
        }
    }
}

impl fmt::Display for SandboxTier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Declarative OS confinement policy applied to the current process or a spawned child.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SandboxPolicy {
    pub role: SandboxRole,
    pub read_only_paths: Vec<PathBuf>,
    pub read_write_paths: Vec<PathBuf>,
    pub allow_network: bool,
    pub allow_child_exec: bool,
    pub fail_closed: bool,
}

impl SandboxPolicy {
    /// Default restrictive policy for an ephemeral in-memory parser worker.
    #[must_use]
    pub fn for_parser_worker(fail_closed: bool) -> Self {
        Self {
            role: SandboxRole::ParserWorker,
            read_only_paths: Vec::new(),
            read_write_paths: Vec::new(),
            allow_network: false,
            allow_child_exec: false,
            fail_closed,
        }
    }

    /// Default policy for the BitTorrent engine confined to `read_write_paths` and `read_only_paths`.
    #[must_use]
    pub fn for_engine(
        read_only_paths: Vec<PathBuf>,
        read_write_paths: Vec<PathBuf>,
        fail_closed: bool,
    ) -> Self {
        Self {
            role: SandboxRole::Engine,
            read_only_paths,
            read_write_paths,
            allow_network: true,
            allow_child_exec: false,
            fail_closed,
        }
    }

    /// Default policy for a dedicated external-hook launcher allowed to `exec` children.
    #[must_use]
    pub fn for_exec_launcher(
        read_only_paths: Vec<PathBuf>,
        read_write_paths: Vec<PathBuf>,
        fail_closed: bool,
    ) -> Self {
        Self {
            role: SandboxRole::ExecLauncher,
            read_only_paths,
            read_write_paths,
            allow_network: false,
            allow_child_exec: true,
            fail_closed,
        }
    }

    /// Default policy for the top-level supervisor process.
    #[must_use]
    pub fn for_supervisor(read_write_paths: Vec<PathBuf>, fail_closed: bool) -> Self {
        Self {
            role: SandboxRole::Supervisor,
            read_only_paths: Vec::new(),
            read_write_paths,
            allow_network: false,
            allow_child_exec: true,
            fail_closed,
        }
    }
}

/// Structured telemetry describing the confinement primitives actually active after sandboxing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SandboxReport {
    pub role: SandboxRole,
    pub tier: SandboxTier,
    pub landlock_abi: Option<u32>,
    pub seccomp_mode: Option<&'static str>,
    pub job_object_applied: bool,
    pub mitigations_applied: bool,
    pub restricted_token_or_lpac: bool,
    pub seatbelt_applied: bool,
    pub detail: String,
}

impl SandboxReport {
    #[cfg_attr(windows, allow(dead_code))]
    /// Constructs a baseline report for degraded or unsupported sandbox states.
    #[must_use]
    pub fn empty(role: SandboxRole, tier: SandboxTier, detail: impl Into<String>) -> Self {
        Self {
            role,
            tier,
            landlock_abi: None,
            seccomp_mode: None,
            job_object_applied: false,
            mitigations_applied: false,
            restricted_token_or_lpac: false,
            seatbelt_applied: false,
            detail: detail.into(),
        }
    }
}

/// Child process spawned under OS confinement (Job Object / Restricted Token / LPAC on Windows,
/// process group on Unix).
pub struct ConfinedChild {
    pub child: Child,
    #[cfg(windows)]
    job: crate::sandbox_windows::ConfinedJobObject,
    #[cfg(not(windows))]
    group: crate::process::ChildProcessGroup,
    pub report: SandboxReport,
}

impl ConfinedChild {
    /// Non-blocking poll of the confined child, cleaning up any lingering descendants on exit.
    pub fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
        #[cfg(windows)]
        {
            let status = self.child.try_wait()?;
            if status.is_some() {
                let _ = self.job.terminate(1);
            }
            Ok(status)
        }
        #[cfg(not(windows))]
        {
            self.group.try_wait(&mut self.child)
        }
    }

    /// Waits for the confined child to exit and ensures any child-tree handles are terminated.
    pub fn wait(&mut self) -> io::Result<ExitStatus> {
        let status = self.child.wait()?;
        #[cfg(windows)]
        {
            let _ = self.job.terminate(1);
        }
        Ok(status)
    }

    /// Force-terminates the confined child and all processes in its group/job.
    pub fn terminate(&self, exit_code: u32) -> io::Result<()> {
        #[cfg(windows)]
        {
            self.job.terminate(exit_code)
        }
        #[cfg(not(windows))]
        {
            self.group.terminate(exit_code)
        }
    }
}

/// Applies OS-native self-confinement to the **calling** process according to `policy`.
///
/// # Errors
/// Returns an `io::Error` when `policy.fail_closed` is `true` and mandatory confinement
/// primitives fail to install, or when `policy` contains invalid parameters.
pub fn apply_current_process_sandbox(policy: &SandboxPolicy) -> io::Result<SandboxReport> {
    #[cfg(miri)]
    {
        if policy.fail_closed {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "OS sandbox syscalls are disabled under Miri",
            ));
        }
        return Ok(SandboxReport::empty(
            policy.role,
            SandboxTier::Degraded,
            "OS sandbox syscalls skipped under Miri",
        ));
    }

    #[cfg(all(not(miri), target_os = "linux"))]
    {
        crate::sandbox_linux::apply_linux_sandbox(policy)
    }

    #[cfg(all(not(miri), windows))]
    {
        crate::sandbox_windows::apply_windows_sandbox(policy)
    }

    #[cfg(all(not(miri), target_os = "macos"))]
    {
        crate::sandbox_macos::apply_macos_sandbox(policy)
    }

    #[cfg(all(not(miri), not(any(target_os = "linux", windows, target_os = "macos"))))]
    {
        if policy.fail_closed {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "OS sandboxing is unsupported on this platform",
            ))
        } else {
            Ok(SandboxReport::empty(
                policy.role,
                SandboxTier::Degraded,
                "OS sandboxing unsupported on this target",
            ))
        }
    }
}

/// Spawns `cmd` inside OS-enforced child confinement matching `policy`.
///
/// - **Windows:** spawns suspended inside a `KILL_ON_JOB_CLOSE` + UI-restricted Job Object
///   (with `ActiveProcessLimit = 1` when `!policy.allow_child_exec`), and for `ParserWorker`
///   applies capability-less AppContainer (`SECURITY_CAPABILITIES`) or falls back to
///   `CreateRestrictedToken(DISABLE_MAX_PRIVILEGE)`.
/// - **Unix:** spawns in a dedicated [`crate::process::ChildProcessGroup`] (`setpgid(0, 0)`),
///   reporting `BestEffort` until the child installs its in-process Landlock/Seccomp/Seatbelt
///   policy via [`apply_current_process_sandbox`].
pub fn spawn_confined_child(
    cmd: &mut Command,
    policy: &SandboxPolicy,
) -> io::Result<ConfinedChild> {
    #[cfg(miri)]
    {
        let _ = (cmd, policy);
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "spawning OS processes is unsupported under Miri",
        ));
    }

    #[cfg(all(not(miri), windows))]
    {
        let (child, job, report) =
            crate::sandbox_windows::spawn_windows_confined_child(cmd, policy)?;
        Ok(ConfinedChild { child, job, report })
    }

    #[cfg(all(not(miri), not(windows)))]
    {
        let (child, group) = crate::process::spawn_in_process_group(cmd)?;
        let report = SandboxReport::empty(
            policy.role,
            SandboxTier::BestEffort,
            "spawned in isolated process group; child must apply self-sandbox",
        );
        Ok(ConfinedChild {
            child,
            group,
            report,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn miri_policy_constructors_and_labels_are_consistent() {
        let pw = SandboxPolicy::for_parser_worker(true);
        assert_eq!(pw.role, SandboxRole::ParserWorker);
        assert!(!pw.allow_network);
        assert!(!pw.allow_child_exec);
        assert!(pw.fail_closed);
        assert_eq!(pw.role.as_str(), "parser_worker");

        let eng = SandboxPolicy::for_engine(vec![], vec![PathBuf::from("/tmp/data")], true);
        assert_eq!(eng.role, SandboxRole::Engine);
        assert!(eng.allow_network);
        assert!(!eng.allow_child_exec);
        assert_eq!(eng.role.as_str(), "engine");

        let ex = SandboxPolicy::for_exec_launcher(vec![], vec![], false);
        assert_eq!(ex.role, SandboxRole::ExecLauncher);
        assert!(!ex.allow_network);
        assert!(ex.allow_child_exec);
        assert_eq!(ex.role.as_str(), "exec_launcher");

        let sup = SandboxPolicy::for_supervisor(vec![], false);
        assert_eq!(sup.role, SandboxRole::Supervisor);
        assert!(sup.allow_child_exec);
        assert_eq!(sup.role.as_str(), "supervisor");

        assert_eq!(SandboxTier::Enforced.as_str(), "enforced");
        assert_eq!(SandboxTier::BestEffort.as_str(), "best_effort");
        assert_eq!(SandboxTier::Degraded.as_str(), "degraded");
    }
}
