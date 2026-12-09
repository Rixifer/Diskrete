//! Subprocess process-group lifecycle and safe known-folder helpers isolated in `bt-sys`.

use std::io;
use std::path::PathBuf;
use std::process::{Child, ExitStatus};
#[cfg(unix)]
use std::sync::atomic::{AtomicBool, Ordering};

/// Validates and converts an OS child PID into a positive POSIX `pgid` (`1..=i32::MAX`)
/// so negating `-pgid` in `killpg` / `kill(-pgid, ...)` cannot overflow or target `0` / `-1`.
#[must_use]
pub const fn validated_pgid_from_pid(pid: u32) -> Option<i32> {
    if pid == 0 || pid > i32::MAX as u32 {
        return None;
    }
    Some(pid as i32)
}

/// Force-terminates an entire hook/child process group (`SIGKILL`) on Unix.
///
/// This is the raw primitive: it signals whatever process group currently has id `pid`.
/// A process-group id is only guaranteed to still name *your* group while its leader has
/// not been reaped (or another member is still alive), so prefer [`ChildProcessGroup`],
/// which refuses to signal once the leader has been reaped and the id may have been recycled.
///
/// On Windows, terminates cleanly as a no-op because callers use [`ChildProcessGroup`]
/// (a Win32 Job Object with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`) to terminate the
/// child and all descendants together.
pub fn kill_process_group(pid: u32) -> io::Result<()> {
    #[cfg(unix)]
    {
        let Some(neg_pgid) = validated_pgid_from_pid(pid).and_then(i32::checked_neg) else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("invalid process group id from pid {pid}"),
            ));
        };
        // SAFETY: `neg_pgid` is strictly in `(-i32::MAX)..=-1`, so `kill(neg_pgid, ...)`
        // targets only the child process group and cannot become `0`/`-1` (kill-all).
        let rc = unsafe { libc::kill(neg_pgid as libc::pid_t, libc::SIGKILL) };
        if rc != 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ESRCH) {
                return Ok(());
            }
            return Err(err);
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let _ = validated_pgid_from_pid(pid);
        Ok(())
    }
}

/// Observed lifecycle state of a Unix process-group leader (our direct child).
#[cfg(unix)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LeaderState {
    /// Still running: its pid (== pgid) is in use.
    Running,
    /// Exited but not yet reaped (zombie): its pid (== pgid) is still reserved.
    ExitedUnreaped,
    /// Already reaped (or never waitable): the pid/pgid may have been recycled.
    Reaped,
}

/// Non-destructively probes the leader with `waitid(P_PID, .., WEXITED | WNOHANG | WNOWAIT)`.
///
/// `WNOWAIT` leaves an exited leader as a zombie, so this never steals the exit status from
/// the owning [`Child`].
#[cfg(unix)]
fn probe_leader_state(pid: u32) -> io::Result<LeaderState> {
    let Some(positive_pid) = validated_pgid_from_pid(pid) else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid child pid {pid}"),
        ));
    };
    // `positive_pid` is in `1..=i32::MAX`, which every platform's `id_t` represents exactly.
    let id = positive_pid as libc::id_t;
    loop {
        // SAFETY: `siginfo_t` is a plain C struct; zero-initialization is valid and required so
        // "no state change" (`WNOHANG`) is distinguishable on kernels that leave it untouched.
        let mut info: libc::siginfo_t = unsafe { core::mem::zeroed() };
        // SAFETY: `info` is valid writable stack storage and the option flags are valid for
        // `waitid`; `WNOWAIT` keeps the child waitable for its owning `Child`.
        let rc = unsafe {
            libc::waitid(
                libc::P_PID,
                id,
                &raw mut info,
                libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
            )
        };
        if rc == 0 {
            // `si_signo` is `SIGCHLD` when an exited child was found and stays `0` otherwise.
            return Ok(if info.si_signo == 0 {
                LeaderState::Running
            } else {
                LeaderState::ExitedUnreaped
            });
        }
        let err = io::Error::last_os_error();
        match err.raw_os_error() {
            Some(code) if code == libc::EINTR => {}
            Some(code) if code == libc::ECHILD => return Ok(LeaderState::Reaped),
            _ => return Err(err),
        }
    }
}

/// Cross-platform RAII process-group supervisor.
///
/// - **Windows:** owns a Job Object configured with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`. The
///   child and every descendant are killed on [`terminate`](Self::terminate), when
///   [`try_wait`](Self::try_wait) observes the leader's exit, or on `Drop` (closing the last
///   job handle), which prevents grandchild pipe-hang deadlocks. Job handles are never recycled
///   while owned, so `Drop` is always safe.
/// - **Unix:** tracks the child's pid, which is also its process-group id (`setpgid(0, 0)`).
///   `SIGKILL` is sent to `-pgid` by `terminate`, by `try_wait` when it observes the leader's
///   exit (before reaping it), and by `Drop` as a backstop — but **only while the leader has
///   not been reaped**. A pgid is only guaranteed to still name this group while its leader is
///   running or an unreaped zombie; once the leader is reaped and the group is empty, the id
///   can be recycled by an unrelated process group, so the group is never signalled then.
///
/// Consequences for Unix callers:
/// - Poll with [`try_wait`](Self::try_wait) instead of `Child::try_wait` so backgrounded
///   grandchildren are killed at the moment the leader exits.
/// - Call [`terminate`](Self::terminate) (or drop the group) *before* `Child::wait` /
///   `Child::try_wait` reap the leader. After a direct reap, `terminate` and `Drop` are
///   deliberate no-ops and surviving grandchildren are left alone.
/// - The reap check and the signal are two syscalls; the guarantee assumes nothing else in the
///   process reaps the leader concurrently (for example a `waitpid(-1, ..)` loop).
pub struct ChildProcessGroup {
    #[cfg(windows)]
    job_handle: windows_sys::Win32::Foundation::HANDLE,
    #[cfg(unix)]
    pgid: Option<u32>,
    /// Latched once the leader is known to have been reaped; no group signal is sent afterwards.
    #[cfg(unix)]
    leader_reaped: AtomicBool,
}

#[cfg(windows)]
// SAFETY: A Win32 Job Object `HANDLE` can be safely sent between threads and closed once on `Drop`.
unsafe impl Send for ChildProcessGroup {}

impl ChildProcessGroup {
    /// Creates an empty process group (allocating a Win32 Job Object with
    /// `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` on Windows).
    pub fn new() -> io::Result<Self> {
        #[cfg(windows)]
        {
            use windows_sys::Win32::Foundation::CloseHandle;
            use windows_sys::Win32::System::JobObjects::{
                CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
                JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
                SetInformationJobObject,
            };

            // SAFETY: Null security attributes and unnamed job object are valid Win32 parameters.
            let job = unsafe { CreateJobObjectW(core::ptr::null(), core::ptr::null()) };
            if job.is_null() {
                return Err(io::Error::last_os_error());
            }

            // SAFETY: `JOBOBJECT_EXTENDED_LIMIT_INFORMATION` is a plain C struct; zero-init is valid.
            let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { core::mem::zeroed() };
            info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            let info_len =
                u32::try_from(core::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>())
                    .unwrap_or(144);
            // SAFETY: `job` is a valid owned Job Object handle and `info` is valid stack storage.
            let ok = unsafe {
                SetInformationJobObject(
                    job,
                    JobObjectExtendedLimitInformation,
                    (&raw const info).cast(),
                    info_len,
                )
            };
            if ok == 0 {
                let err = io::Error::last_os_error();
                // SAFETY: `job` is owned locally and closed on setup failure.
                unsafe {
                    let _ = CloseHandle(job);
                }
                return Err(err);
            }
            Ok(Self { job_handle: job })
        }
        #[cfg(unix)]
        {
            Ok(Self {
                pgid: None,
                leader_reaped: AtomicBool::new(false),
            })
        }
        #[cfg(not(any(unix, windows)))]
        {
            Ok(Self {})
        }
    }

    /// Assigns an already-spawned [`Child`] process to this process group.
    ///
    /// On Windows a child that is already running may have spawned descendants that are not in
    /// the job; use [`spawn_in_process_group`], which assigns the child before it can run.
    pub fn assign_child(&mut self, child: &Child) -> io::Result<()> {
        #[cfg(windows)]
        {
            use std::os::windows::io::AsRawHandle as _;
            use windows_sys::Win32::System::JobObjects::AssignProcessToJobObject;

            // SAFETY: `self.job_handle` is a valid Job Object and `child.as_raw_handle()` is a live process handle.
            let ok = unsafe { AssignProcessToJobObject(self.job_handle, child.as_raw_handle()) };
            if ok == 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        }
        #[cfg(unix)]
        {
            let pid = child.id();
            let _ = validated_pgid_from_pid(pid).ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("invalid child pid {pid}"),
                )
            })?;
            self.pgid = Some(pid);
            self.leader_reaped.store(false, Ordering::Release);
            Ok(())
        }
        #[cfg(not(any(unix, windows)))]
        {
            let _ = child;
            Ok(())
        }
    }

    /// Sends `SIGKILL` to the tracked group iff its leader has not been reaped yet.
    ///
    /// Returns `Ok(true)` when the signal was sent and `Ok(false)` when it was withheld because
    /// the leader is already reaped (the pgid may name an unrelated group by now).
    #[cfg(unix)]
    fn kill_group_while_leader_unreaped(&self) -> io::Result<bool> {
        let Some(pid) = self.pgid else {
            return Ok(false);
        };
        if self.leader_reaped.load(Ordering::Acquire) {
            return Ok(false);
        }
        match probe_leader_state(pid)? {
            LeaderState::Reaped => {
                self.leader_reaped.store(true, Ordering::Release);
                Ok(false)
            }
            LeaderState::Running | LeaderState::ExitedUnreaped => {
                kill_process_group(pid)?;
                Ok(true)
            }
        }
    }

    /// Terminates every process in the group (child and all grandchildren).
    ///
    /// On Unix this must run before the leader is reaped (`Child::wait` / `Child::try_wait`);
    /// afterwards it is a no-op returning `Ok(())`, because the pgid may have been recycled.
    pub fn terminate(&self, exit_code: u32) -> io::Result<()> {
        #[cfg(windows)]
        {
            use windows_sys::Win32::System::JobObjects::TerminateJobObject;
            // SAFETY: `self.job_handle` is an owned Job Object handle.
            let ok = unsafe { TerminateJobObject(self.job_handle, exit_code) };
            if ok == 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        }
        #[cfg(unix)]
        {
            let _ = exit_code;
            self.kill_group_while_leader_unreaped().map(|_| ())
        }
        #[cfg(not(any(unix, windows)))]
        {
            let _ = exit_code;
            Ok(())
        }
    }

    /// Non-blocking poll of the group leader that also ends the rest of the group.
    ///
    /// Behaves like [`Child::try_wait`], except that when the leader has exited every remaining
    /// group member (for example a backgrounded grandchild still holding the leader's pipes) is
    /// killed as well:
    /// - Unix: the exit is observed with `waitid(.., WNOWAIT)`, `SIGKILL` is sent to `-pgid`
    ///   while the leader is still an unreaped zombie (so the pgid cannot have been recycled),
    ///   and only then is the leader reaped.
    /// - Windows: the Job Object is terminated once the leader's exit status is available.
    ///
    /// `child` must be the process that was spawned into / assigned to this group; any other
    /// child is simply polled.
    pub fn try_wait(&self, child: &mut Child) -> io::Result<Option<ExitStatus>> {
        #[cfg(windows)]
        {
            use windows_sys::Win32::System::JobObjects::TerminateJobObject;
            let status = child.try_wait()?;
            if status.is_some() {
                // SAFETY: `self.job_handle` is an owned Job Object handle. Best-effort: an empty
                // job is fine, and `Drop` still closes the handle (`KILL_ON_JOB_CLOSE`).
                unsafe {
                    let _ = TerminateJobObject(self.job_handle, 1);
                }
            }
            Ok(status)
        }
        #[cfg(unix)]
        {
            let Some(pid) = self.pgid.filter(|&tracked| tracked == child.id()) else {
                return child.try_wait();
            };
            if self.leader_reaped.load(Ordering::Acquire) {
                return child.try_wait();
            }
            match probe_leader_state(pid)? {
                LeaderState::Running => Ok(None),
                LeaderState::ExitedUnreaped => {
                    // The zombie leader still reserves `pid`, so `-pgid` is still our group.
                    let _ = kill_process_group(pid);
                    let status = child.wait()?;
                    self.leader_reaped.store(true, Ordering::Release);
                    Ok(Some(status))
                }
                LeaderState::Reaped => {
                    self.leader_reaped.store(true, Ordering::Release);
                    child.try_wait()
                }
            }
        }
        #[cfg(not(any(unix, windows)))]
        {
            child.try_wait()
        }
    }
}

impl Drop for ChildProcessGroup {
    fn drop(&mut self) {
        #[cfg(windows)]
        {
            use windows_sys::Win32::Foundation::CloseHandle;
            if !self.job_handle.is_null() {
                // SAFETY: `self.job_handle` is uniquely owned and `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`
                // kills all processes in the job when the final handle closes.
                unsafe {
                    let _ = CloseHandle(self.job_handle);
                }
                self.job_handle = core::ptr::null_mut();
            }
        }
        #[cfg(unix)]
        {
            // Backstop: kill the group only while the leader is still unreaped, so a recycled
            // pgid is never signalled. Errors cannot be reported from `Drop`.
            let _ = self.kill_group_while_leader_unreaped();
        }
    }
}

/// Kills and reaps a child whose group setup failed so it is never left behind.
fn kill_and_reap(mut child: Child) {
    let _ = child.kill();
    let _ = child.wait();
}

/// Windows: spawns `cmd` suspended, assigns it to `group`'s Job Object, then resumes it.
///
/// `before_assign` runs between process creation and job assignment; production passes a no-op
/// and tests use it to prove the child cannot run (and spawn descendants) before it is jobbed.
#[cfg(windows)]
fn spawn_suspended_into_job(
    cmd: &mut std::process::Command,
    group: &mut ChildProcessGroup,
    extra_creation_flags: u32,
    before_assign: impl FnOnce(),
) -> io::Result<Child> {
    use std::os::windows::process::CommandExt as _;
    const CREATE_SUSPENDED: u32 = 0x0000_0004;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    cmd.creation_flags(extra_creation_flags | CREATE_NO_WINDOW | CREATE_SUSPENDED);
    let child = cmd.spawn()?;
    before_assign();
    let setup = group
        .assign_child(&child)
        .and_then(|()| resume_suspended_child(&child));
    if let Err(err) = setup {
        // Never leave a suspended or un-jobbed child behind.
        kill_and_reap(child);
        return Err(err);
    }
    Ok(child)
}

/// Resumes the primary thread of a child created with `CREATE_SUSPENDED`.
#[cfg(windows)]
fn resume_suspended_child(child: &Child) -> io::Result<()> {
    use std::os::windows::io::AsRawHandle as _;
    use std::os::windows::process::ChildExt as _;
    use windows_sys::Win32::System::Threading::ResumeThread;

    // `ChildExt::main_thread_handle` (stable since Rust 1.100) is the primary-thread handle
    // returned by `CreateProcessW`, so exactly the suspended thread is resumed.
    let thread = child.main_thread_handle();
    // SAFETY: `thread` is the child's live primary-thread handle (`THREAD_ALL_ACCESS`), borrowed
    // from `child` for the duration of the call.
    let previous_suspend_count = unsafe { ResumeThread(thread.as_raw_handle()) };
    if previous_suspend_count == u32::MAX {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Spawns `cmd` inside a dedicated [`ChildProcessGroup`].
///
/// - Unix: sets `process_group(0)` (`POSIX_SPAWN_SETPGROUP` / `setpgid(0, 0)`) so the child leads its own process group without forcing `fork()` via `pre_exec` on macOS.
/// - Windows: the child is created with `CREATE_SUSPENDED | CREATE_NO_WINDOW`, assigned to a
///   `KILL_ON_JOB_CLOSE` Job Object and only then resumed, so nothing it spawns can escape the
///   job. If assignment or resume fails, the child is killed and reaped and the error returned.
///
/// On Windows this owns the command's process creation flags: flags set earlier through
/// `CommandExt::creation_flags` are replaced (std has no getter to merge them). Use
/// [`spawn_in_process_group_with_creation_flags`] to add flags.
pub fn spawn_in_process_group(
    cmd: &mut std::process::Command,
) -> io::Result<(Child, ChildProcessGroup)> {
    spawn_in_process_group_with_creation_flags(cmd, 0)
}

/// Like [`spawn_in_process_group`], additionally OR-ing `extra_creation_flags` into the Windows
/// process creation flags (ignored on other platforms).
pub fn spawn_in_process_group_with_creation_flags(
    cmd: &mut std::process::Command,
    extra_creation_flags: u32,
) -> io::Result<(Child, ChildProcessGroup)> {
    let mut group = ChildProcessGroup::new()?;

    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt as _;
        let _ = extra_creation_flags;
        cmd.process_group(0);
        let child = cmd.spawn()?;
        if let Err(err) = group.assign_child(&child) {
            kill_and_reap(child);
            return Err(err);
        }
        Ok((child, group))
    }

    #[cfg(windows)]
    {
        let child = spawn_suspended_into_job(cmd, &mut group, extra_creation_flags, || {})?;
        Ok((child, group))
    }

    #[cfg(not(any(unix, windows)))]
    {
        let _ = extra_creation_flags;
        let child = cmd.spawn()?;
        if let Err(err) = group.assign_child(&child) {
            kill_and_reap(child);
            return Err(err);
        }
        Ok((child, group))
    }
}

/// Resolves Windows `Program Files` directory safely via `SHGetKnownFolderPath(FOLDERID_ProgramFiles)`
/// without trusting mutable `%ProgramFiles%` environment variables.
pub fn known_program_files_dir() -> io::Result<PathBuf> {
    #[cfg(windows)]
    {
        use std::ffi::OsString;
        use std::os::windows::ffi::OsStringExt as _;
        use windows_sys::Win32::System::Com::CoTaskMemFree;
        use windows_sys::Win32::UI::Shell::{FOLDERID_ProgramFiles, SHGetKnownFolderPath};

        struct CoTaskMemGuard(*mut u16);
        impl Drop for CoTaskMemGuard {
            fn drop(&mut self) {
                if !self.0.is_null() {
                    // SAFETY: `self.0` was allocated by `SHGetKnownFolderPath` and must be freed via `CoTaskMemFree`.
                    unsafe { CoTaskMemFree(self.0.cast()) };
                }
            }
        }

        let folder_id = FOLDERID_ProgramFiles;
        let mut wide_ptr: *mut u16 = core::ptr::null_mut();
        // SAFETY: `folder_id` is a valid GUID and `wide_ptr` is valid stack storage.
        let hr = unsafe {
            SHGetKnownFolderPath(
                &raw const folder_id,
                0,
                core::ptr::null_mut(),
                &raw mut wide_ptr,
            )
        };
        let _guard = CoTaskMemGuard(wide_ptr);
        if hr < 0 || wide_ptr.is_null() {
            return Err(io::Error::from_raw_os_error(hr));
        }
        let mut len = 0_usize;
        while len < 32_768 {
            // SAFETY: `wide_ptr` is NUL-terminated UTF-16 from `SHGetKnownFolderPath`.
            let ch = unsafe { *wide_ptr.add(len) };
            if ch == 0 {
                break;
            }
            len = len.saturating_add(1);
        }
        // SAFETY: `wide_ptr` is valid for `len` `u16` elements.
        let slice = unsafe { core::slice::from_raw_parts(wide_ptr, len) };
        Ok(PathBuf::from(OsString::from_wide(slice)))
    }
    #[cfg(not(windows))]
    {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "known_program_files_dir is Windows-only",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn miri_validated_pgid_rejects_zero_and_overflow() {
        assert_eq!(validated_pgid_from_pid(0), None);
        assert_eq!(validated_pgid_from_pid(1), Some(1));
        assert_eq!(validated_pgid_from_pid(12_345), Some(12_345));
        assert_eq!(validated_pgid_from_pid(i32::MAX as u32), Some(i32::MAX));
        assert_eq!(
            validated_pgid_from_pid((i32::MAX as u32).saturating_add(1)),
            None
        );
        assert_eq!(validated_pgid_from_pid(u32::MAX), None);
    }

    /// Returns `true` once `pipe` reaches EOF within `timeout`, i.e. every process that
    /// inherited its write end (child and grandchildren) is gone.
    #[cfg(all(not(miri), any(unix, windows)))]
    fn pipe_reaches_eof_within<R: std::io::Read + Send + 'static>(
        mut pipe: R,
        timeout: std::time::Duration,
    ) -> bool {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = pipe.read_to_end(&mut buf);
            let _ = tx.send(());
        });
        rx.recv_timeout(timeout).is_ok()
    }

    #[cfg(all(not(miri), windows))]
    #[test]
    fn windows_known_program_files_dir_resolves_existing_dir() {
        let dir = known_program_files_dir()
            .unwrap_or_else(|e| panic!("known_program_files_dir failed: {e}"));
        assert!(dir.is_dir(), "expected Program Files dir to exist: {dir:?}");
    }

    #[cfg(all(not(miri), windows))]
    #[test]
    fn windows_job_object_kills_child_and_grandchild_releasing_pipe() {
        use std::process::{Command, Stdio};

        let mut cmd = Command::new("cmd.exe");
        // Child spawns a long-lived grandchild inheriting stdout, then stays open.
        cmd.args([
            "/C",
            "start /B powershell -NoProfile -Command \"Start-Sleep -Seconds 30\" & ping -n 30 127.0.0.1 > nul",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::null());

        let (mut child, group) = spawn_in_process_group(&mut cmd)
            .unwrap_or_else(|e| panic!("spawn_in_process_group failed: {e}"));
        let stdout = child.stdout.take();
        // Give child brief moment to spawn grandchild holding stdout handle.
        std::thread::sleep(std::time::Duration::from_millis(250));

        group
            .terminate(1)
            .unwrap_or_else(|e| panic!("Job Object terminate failed: {e}"));
        drop(group);
        let _ = child.wait();

        // Reading stdout to EOF must return promptly because Job Object killed child + grandchild.
        if let Some(out) = stdout {
            assert!(
                pipe_reaches_eof_within(out, std::time::Duration::from_secs(3)),
                "stdout pipe deadlocked — grandchild survived Job Object termination"
            );
        }
    }

    /// Regression test: the child must join the Job Object while suspended before executing any
    /// instructions so an immediate grandchild cannot escape the job.
    #[cfg(all(not(miri), windows))]
    #[test]
    fn windows_instant_grandchild_cannot_escape_job_because_child_starts_suspended() {
        use std::process::{Command, Stdio};

        let mut cmd = Command::new("cmd.exe");
        // The child immediately starts a long-lived grandchild that inherits stdout, then exits.
        cmd.args(["/C", "start /B ping -n 30 127.0.0.1"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());

        let mut group =
            ChildProcessGroup::new().unwrap_or_else(|e| panic!("job creation failed: {e}"));
        let mut child = spawn_suspended_into_job(&mut cmd, &mut group, 0, || {
            std::thread::sleep(std::time::Duration::from_millis(750));
        })
        .unwrap_or_else(|e| panic!("suspended spawn failed: {e}"));
        let stdout = child
            .stdout
            .take()
            .unwrap_or_else(|| panic!("child stdout pipe missing"));

        // The leader exits right after `start /B`; the grandchild keeps running inside the job.
        let status = child
            .wait()
            .unwrap_or_else(|e| panic!("wait for child failed: {e}"));
        assert!(status.success(), "cmd.exe launcher failed: {status:?}");

        drop(group);
        assert!(
            pipe_reaches_eof_within(stdout, std::time::Duration::from_secs(5)),
            "grandchild escaped the Job Object: stdout pipe still open after the group was dropped"
        );
    }

    /// Verifies `try_wait` terminates the rest of the job as soon as the leader's exit is observed.
    #[cfg(all(not(miri), windows))]
    #[test]
    fn windows_try_wait_terminates_job_when_leader_exits() {
        use std::process::{Command, Stdio};

        let mut cmd = Command::new("cmd.exe");
        cmd.args(["/C", "start /B ping -n 30 127.0.0.1"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        let (mut child, group) = spawn_in_process_group(&mut cmd)
            .unwrap_or_else(|e| panic!("spawn_in_process_group failed: {e}"));
        let stdout = child
            .stdout
            .take()
            .unwrap_or_else(|| panic!("child stdout pipe missing"));

        let started = std::time::Instant::now();
        let status = loop {
            match group.try_wait(&mut child) {
                Ok(Some(status)) => break status,
                Ok(None) => {
                    assert!(
                        started.elapsed() < std::time::Duration::from_secs(10),
                        "leader did not exit in time"
                    );
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
                Err(err) => panic!("try_wait failed: {err}"),
            }
        };
        assert!(status.success(), "cmd.exe launcher failed: {status:?}");
        // The group is still alive here: only `try_wait` can have killed the grandchild.
        assert!(
            pipe_reaches_eof_within(stdout, std::time::Duration::from_secs(5)),
            "grandchild survived try_wait observing the leader's exit"
        );
        drop(group);
    }

    #[cfg(all(not(miri), unix))]
    fn spawn_sh_in_group(script: &str) -> (Child, ChildProcessGroup, std::process::ChildStdout) {
        use std::process::{Command, Stdio};

        let mut cmd = Command::new("/bin/sh");
        cmd.args(["-c", script])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        let (mut child, group) = spawn_in_process_group(&mut cmd)
            .unwrap_or_else(|e| panic!("spawn_in_process_group failed: {e}"));
        let stdout = child
            .stdout
            .take()
            .unwrap_or_else(|| panic!("child stdout pipe missing"));
        (child, group, stdout)
    }

    /// Reads the first stdout line (the backgrounded grandchild's pid printed via `echo $!`).
    #[cfg(all(not(miri), unix))]
    fn read_pid_line(
        child: &mut Child,
        stdout: std::process::ChildStdout,
    ) -> (i32, std::io::BufReader<std::process::ChildStdout>) {
        use std::io::BufRead as _;

        let mut reader = std::io::BufReader::new(stdout);
        let mut line = String::new();
        reader
            .read_line(&mut line)
            .unwrap_or_else(|e| panic!("reading grandchild pid failed: {e}"));
        let pid: i32 = line.trim().parse().unwrap_or_else(|e| {
            let status = child.try_wait();
            panic!("grandchild pid '{line}' did not parse: {e} (leader try_wait={status:?})")
        });
        assert!(pid > 1, "implausible grandchild pid {pid}");
        (pid, reader)
    }

    /// Verifies `Drop` kills the Unix process group even when a backgrounded grandchild is holding
    /// pipes open while the leader is unreaped.
    #[cfg(all(not(miri), unix))]
    #[test]
    fn unix_drop_kills_backgrounded_grandchild_while_leader_unreaped() {
        let (mut child, group, stdout) = spawn_sh_in_group("sleep 30 & echo $!; wait");
        let (_grandchild_pid, reader) = read_pid_line(&mut child, stdout);

        // Leader (`sh`, blocked in `wait`) and grandchild (`sleep`) are both alive and unreaped.
        drop(group);

        assert!(
            pipe_reaches_eof_within(reader, std::time::Duration::from_secs(5)),
            "backgrounded grandchild survived ChildProcessGroup drop"
        );
        let status = child
            .wait()
            .unwrap_or_else(|e| panic!("reaping leader failed: {e}"));
        assert!(!status.success(), "leader should have been SIGKILLed");
    }

    /// Verifies polling through `try_wait` kills group stragglers when the leader exits before
    /// being reaped.
    #[cfg(all(not(miri), unix))]
    #[test]
    fn unix_try_wait_kills_backgrounded_grandchild_when_leader_exits() {
        let (mut child, group, stdout) = spawn_sh_in_group("sleep 30 & echo $!; exit 0");
        let (_grandchild_pid, reader) = read_pid_line(&mut child, stdout);

        let started = std::time::Instant::now();
        let status = loop {
            match group.try_wait(&mut child) {
                Ok(Some(status)) => break status,
                Ok(None) => {
                    assert!(
                        started.elapsed() < std::time::Duration::from_secs(10),
                        "leader did not exit in time"
                    );
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
                Err(err) => panic!("try_wait failed: {err}"),
            }
        };
        assert!(status.success(), "leader exit status lost: {status:?}");
        // The group is still alive here: only `try_wait` can have killed the grandchild.
        assert!(
            pipe_reaches_eof_within(reader, std::time::Duration::from_secs(5)),
            "backgrounded grandchild survived try_wait observing the leader's exit"
        );
        // Polling again after the reap reports the cached status and never signals the group.
        assert!(matches!(group.try_wait(&mut child), Ok(Some(_))));
        assert!(group.terminate(1).is_ok());
        drop(group);
    }

    /// Verifies neither `terminate` nor `Drop` signals the pgid once the leader has been reaped,
    /// avoiding recycled-pgid hazards.
    #[cfg(all(not(miri), unix))]
    #[test]
    fn unix_group_is_not_signalled_after_leader_was_reaped() {
        let (mut child, group, stdout) = spawn_sh_in_group("sleep 30 & echo $!; exit 0");
        let (grandchild_pid, reader) = read_pid_line(&mut child, stdout);

        // Reap the leader directly, bypassing the group.
        let status = child
            .wait()
            .unwrap_or_else(|e| panic!("reaping leader failed: {e}"));
        assert!(status.success());

        assert!(group.terminate(1).is_ok());
        drop(group);
        assert!(
            !pipe_reaches_eof_within(reader, std::time::Duration::from_millis(400)),
            "group was signalled after its leader had been reaped (recycled-pgid hazard)"
        );

        // Clean up the deliberately surviving grandchild.
        // SAFETY: `grandchild_pid` is the still-running `sleep` this test started (validated > 1).
        unsafe {
            let _ = libc::kill(grandchild_pid, libc::SIGKILL);
        }
    }

    /// Verifies `terminate` before reaping kills both the leader and any backgrounded grandchild.
    #[cfg(all(not(miri), unix))]
    #[test]
    fn unix_terminate_before_reap_kills_leader_and_grandchild() {
        let (mut child, group, stdout) = spawn_sh_in_group("sleep 30 & echo $!; wait");
        let (_grandchild_pid, reader) = read_pid_line(&mut child, stdout);

        group
            .terminate(1)
            .unwrap_or_else(|e| panic!("terminate failed: {e}"));
        let _ = child.kill();
        let _ = child.wait();
        drop(group);

        assert!(
            pipe_reaches_eof_within(reader, std::time::Duration::from_secs(5)),
            "grandchild survived terminate()"
        );
    }
}
