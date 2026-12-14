//! Linux Landlock filesystem confinement and raw Seccomp-BPF allowlist/denylist
//! filters (`x86_64` and `aarch64`), implemented directly over `libc::syscall`
//! and `libc::prctl` with zero GPL dependencies.

use std::io;

#[cfg(all(target_os = "linux", not(miri)))]
use crate::sandbox::{SandboxPolicy, SandboxReport};
use crate::sandbox::{SandboxRole, SandboxTier};

/// Target Linux syscall ABI for Seccomp-BPF filter construction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SeccompArch {
    X86_64,
    Aarch64,
}

impl SeccompArch {
    /// Returns the `AUDIT_ARCH_*` constant matching this architecture.
    #[must_use]
    pub const fn audit_arch(self) -> u32 {
        match self {
            // `AUDIT_ARCH_X86_64 = EM_X86_64 (62) | __AUDIT_ARCH_64BIT | __AUDIT_ARCH_LE`
            Self::X86_64 => 0xC000_003E,
            // `AUDIT_ARCH_AARCH64 = EM_AARCH64 (183) | __AUDIT_ARCH_64BIT | __AUDIT_ARCH_LE`
            Self::Aarch64 => 0xC000_00B7,
        }
    }

    /// Returns the compile-time target [`SeccompArch`] when running on a supported Linux CPU.
    #[must_use]
    pub const fn current() -> Option<Self> {
        #[cfg(target_arch = "x86_64")]
        {
            Some(Self::X86_64)
        }
        #[cfg(target_arch = "aarch64")]
        {
            Some(Self::Aarch64)
        }
        #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
        {
            None
        }
    }
}

/// Classic BPF instruction matching Linux `struct sock_filter`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SockFilter {
    pub code: u16,
    pub jt: u8,
    pub jf: u8,
    pub k: u32,
}

const BPF_LD_W_ABS: u16 = 0x20;
const BPF_JMP_JEQ_K: u16 = 0x15;
const BPF_JMP_JGE_K: u16 = 0x35;
const BPF_RET_K: u16 = 0x06;

const SECCOMP_DATA_NR_OFFSET: u32 = 0;
const SECCOMP_DATA_ARCH_OFFSET: u32 = 4;
/// Linux x32 ABI syscall bit (`__X32_SYSCALL_BIT`); shares `AUDIT_ARCH_X86_64`.
const X32_SYSCALL_BIT: u32 = 0x4000_0000;

/// Seccomp action: allow the syscall.
pub const SECCOMP_RET_ALLOW: u32 = 0x7FFF_0000;
/// Seccomp action: terminate the offending process (`SIGSYS`).
pub const SECCOMP_RET_KILL_PROCESS: u32 = 0x8000_0000;
/// Seccomp action: fail the syscall immediately with `errno = EPERM (1)`.
pub const SECCOMP_RET_ERRNO_EPERM: u32 = 0x0005_0001;

#[cfg_attr(not(all(target_os = "linux", not(miri))), allow(dead_code))]
const LANDLOCK_ACCESS_FS_EXECUTE: u64 = 1 << 0;
#[cfg_attr(not(all(target_os = "linux", not(miri))), allow(dead_code))]
const LANDLOCK_ACCESS_FS_WRITE_FILE: u64 = 1 << 1;
#[cfg_attr(not(all(target_os = "linux", not(miri))), allow(dead_code))]
const LANDLOCK_ACCESS_FS_READ_FILE: u64 = 1 << 2;
#[cfg_attr(not(all(target_os = "linux", not(miri))), allow(dead_code))]
const LANDLOCK_ACCESS_FS_READ_DIR: u64 = 1 << 3;
#[cfg_attr(not(all(target_os = "linux", not(miri))), allow(dead_code))]
const LANDLOCK_ACCESS_FS_REMOVE_DIR: u64 = 1 << 4;
#[cfg_attr(not(all(target_os = "linux", not(miri))), allow(dead_code))]
const LANDLOCK_ACCESS_FS_REMOVE_FILE: u64 = 1 << 5;
#[cfg_attr(not(all(target_os = "linux", not(miri))), allow(dead_code))]
const LANDLOCK_ACCESS_FS_MAKE_CHAR: u64 = 1 << 6;
#[cfg_attr(not(all(target_os = "linux", not(miri))), allow(dead_code))]
const LANDLOCK_ACCESS_FS_MAKE_DIR: u64 = 1 << 7;
#[cfg_attr(not(all(target_os = "linux", not(miri))), allow(dead_code))]
const LANDLOCK_ACCESS_FS_MAKE_REG: u64 = 1 << 8;
#[cfg_attr(not(all(target_os = "linux", not(miri))), allow(dead_code))]
const LANDLOCK_ACCESS_FS_MAKE_SOCK: u64 = 1 << 9;
#[cfg_attr(not(all(target_os = "linux", not(miri))), allow(dead_code))]
const LANDLOCK_ACCESS_FS_MAKE_FIFO: u64 = 1 << 10;
#[cfg_attr(not(all(target_os = "linux", not(miri))), allow(dead_code))]
const LANDLOCK_ACCESS_FS_MAKE_BLOCK: u64 = 1 << 11;
#[cfg_attr(not(all(target_os = "linux", not(miri))), allow(dead_code))]
const LANDLOCK_ACCESS_FS_MAKE_SYM: u64 = 1 << 12;
#[cfg_attr(not(all(target_os = "linux", not(miri))), allow(dead_code))]
const LANDLOCK_ACCESS_FS_REFER: u64 = 1 << 13; // ABI >= 2
#[cfg_attr(not(all(target_os = "linux", not(miri))), allow(dead_code))]
const LANDLOCK_ACCESS_FS_TRUNCATE: u64 = 1 << 14; // ABI >= 3

#[cfg_attr(not(all(target_os = "linux", not(miri))), allow(dead_code))]
const fn handled_fs_mask_for_abi(abi: u32) -> u64 {
    let mut mask = LANDLOCK_ACCESS_FS_EXECUTE
        | LANDLOCK_ACCESS_FS_WRITE_FILE
        | LANDLOCK_ACCESS_FS_READ_FILE
        | LANDLOCK_ACCESS_FS_READ_DIR
        | LANDLOCK_ACCESS_FS_REMOVE_DIR
        | LANDLOCK_ACCESS_FS_REMOVE_FILE
        | LANDLOCK_ACCESS_FS_MAKE_CHAR
        | LANDLOCK_ACCESS_FS_MAKE_DIR
        | LANDLOCK_ACCESS_FS_MAKE_REG
        | LANDLOCK_ACCESS_FS_MAKE_SOCK
        | LANDLOCK_ACCESS_FS_MAKE_FIFO
        | LANDLOCK_ACCESS_FS_MAKE_BLOCK
        | LANDLOCK_ACCESS_FS_MAKE_SYM;
    if abi >= 2 {
        mask |= LANDLOCK_ACCESS_FS_REFER;
    }
    if abi >= 3 {
        mask |= LANDLOCK_ACCESS_FS_TRUNCATE;
    }
    mask
}

#[cfg_attr(not(all(target_os = "linux", not(miri))), allow(dead_code))]
const fn landlock_ro_rights(abi: u32) -> u64 {
    (LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_READ_DIR | LANDLOCK_ACCESS_FS_EXECUTE)
        & handled_fs_mask_for_abi(abi)
}

/// Landlock rights granted on read-write download/state roots: excludes `EXECUTE`,
/// `MAKE_FIFO`, `MAKE_SYM`, `MAKE_SOCK` (and device nodes) so untrusted download trees cannot
/// be used to execute binaries or create special files.
#[cfg_attr(not(all(target_os = "linux", not(miri))), allow(dead_code))]
const fn landlock_rw_rights(abi: u32) -> u64 {
    (LANDLOCK_ACCESS_FS_READ_FILE
        | LANDLOCK_ACCESS_FS_WRITE_FILE
        | LANDLOCK_ACCESS_FS_READ_DIR
        | LANDLOCK_ACCESS_FS_REMOVE_DIR
        | LANDLOCK_ACCESS_FS_REMOVE_FILE
        | LANDLOCK_ACCESS_FS_MAKE_DIR
        | LANDLOCK_ACCESS_FS_MAKE_REG
        | LANDLOCK_ACCESS_FS_REFER
        | LANDLOCK_ACCESS_FS_TRUNCATE)
        & handled_fs_mask_for_abi(abi)
}

const fn bpf_stmt(code: u16, k: u32) -> SockFilter {
    SockFilter {
        code,
        jt: 0,
        jf: 0,
        k,
    }
}

const fn bpf_jump(code: u16, k: u32, jt: u8, jf: u8) -> SockFilter {
    SockFilter { code, jt, jf, k }
}

/// Returns the tight `ParserWorker` syscall allowlist for pure in-memory parsing
/// over already-opened descriptors (`read`, `write`, `close`, `brk`, `mmap`,
/// `munmap`, `mprotect`, `mremap`, `madvise`, `futex`, signals, `clock_gettime`,
/// `getrandom`, `poll`/`ppoll`, `fstat`/`newfstatat`, `sched_yield`, `exit*`).
#[must_use]
pub const fn parser_worker_allowed_syscalls(arch: SeccompArch) -> &'static [u32] {
    match arch {
        SeccompArch::X86_64 => &[
            0,   // read
            1,   // write
            3,   // close
            5,   // fstat
            7,   // poll
            9,   // mmap
            10,  // mprotect
            11,  // munmap
            12,  // brk
            14,  // rt_sigprocmask
            15,  // rt_sigreturn
            24,  // sched_yield
            25,  // mremap
            28,  // madvise
            60,  // exit
            131, // sigaltstack
            202, // futex
            219, // restart_syscall
            228, // clock_gettime
            231, // exit_group
            262, // newfstatat
            271, // ppoll
            318, // getrandom
        ],
        SeccompArch::Aarch64 => &[
            57,  // close
            63,  // read
            64,  // write
            73,  // ppoll
            79,  // newfstatat
            80,  // fstat
            93,  // exit
            94,  // exit_group
            98,  // futex
            113, // clock_gettime
            124, // sched_yield
            128, // restart_syscall
            132, // sigaltstack
            135, // rt_sigprocmask
            139, // rt_sigreturn
            214, // brk
            215, // munmap
            216, // mremap
            222, // mmap
            226, // mprotect
            233, // madvise
            278, // getrandom
        ],
    }
}

/// Returns the `Engine` syscall denylist blocking `io_uring`, `execve`/`execveat`
/// (when `!allow_child_exec`), `ptrace`, `mount`, `umount2`, `bpf`, `userfaultfd`,
/// `kexec_*`, kernel module loading, `reboot`, and `swap*`.
#[must_use]
pub fn engine_denied_syscalls(arch: SeccompArch, allow_child_exec: bool) -> Vec<u32> {
    let mut denied = match arch {
        SeccompArch::X86_64 => vec![
            425, // io_uring_setup
            426, // io_uring_enter
            427, // io_uring_register
            101, // ptrace
            165, // mount
            166, // umount2
            321, // bpf
            323, // userfaultfd
            246, // kexec_load
            320, // kexec_file_load
            175, // init_module
            313, // finit_module
            176, // delete_module
            169, // reboot
            167, // swapon
            168, // swapoff
        ],
        SeccompArch::Aarch64 => vec![
            425, // io_uring_setup
            426, // io_uring_enter
            427, // io_uring_register
            117, // ptrace
            40,  // mount
            39,  // umount2
            280, // bpf
            282, // userfaultfd
            104, // kexec_load
            294, // kexec_file_load
            105, // init_module
            273, // finit_module
            106, // delete_module
            142, // reboot
            224, // swapon
            225, // swapoff
        ],
    };
    if !allow_child_exec {
        match arch {
            SeccompArch::X86_64 => {
                denied.push(59); // execve
                denied.push(322); // execveat
            }
            SeccompArch::Aarch64 => {
                denied.push(221); // execve
                denied.push(281); // execveat
            }
        }
    }
    denied
}

fn build_syscall_match_bpf(
    arch: SeccompArch,
    syscalls: &[u32],
    on_match: u32,
    on_default: u32,
) -> io::Result<Vec<SockFilter>> {
    if syscalls.len() > 200 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "seccomp syscall list exceeds single-byte BPF jump range",
        ));
    }
    let count = syscalls.len();
    let mut program = Vec::with_capacity(count.saturating_add(8));

    // Verify `seccomp_data.arch` matches the expected `AUDIT_ARCH_*` first.
    program.push(bpf_stmt(BPF_LD_W_ABS, SECCOMP_DATA_ARCH_OFFSET));
    program.push(bpf_jump(BPF_JMP_JEQ_K, arch.audit_arch(), 1, 0));
    program.push(bpf_stmt(BPF_RET_K, SECCOMP_RET_KILL_PROCESS));
    program.push(bpf_stmt(BPF_LD_W_ABS, SECCOMP_DATA_NR_OFFSET));
    if matches!(arch, SeccompArch::X86_64) {
        // Reject x32 ABI syscalls (`nr >= __X32_SYSCALL_BIT`), which share `AUDIT_ARCH_X86_64`
        // and would otherwise bypass an x86_64 denylist (e.g. x32 execve `0x4000_0208`).
        program.push(bpf_jump(BPF_JMP_JGE_K, X32_SYSCALL_BIT, 0, 1));
        program.push(bpf_stmt(BPF_RET_K, SECCOMP_RET_KILL_PROCESS));
    }

    // Each `JEQ` jumps over the remaining `JEQ` instructions and `on_default` to `on_match`.
    for (idx, &nr) in syscalls.iter().enumerate() {
        let jump_to_match = count.saturating_sub(idx);
        let jt = u8::try_from(jump_to_match).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "BPF jump offset exceeds u8")
        })?;
        program.push(bpf_jump(BPF_JMP_JEQ_K, nr, jt, 0));
    }
    program.push(bpf_stmt(BPF_RET_K, on_default));
    program.push(bpf_stmt(BPF_RET_K, on_match));
    Ok(program)
}

/// Builds the fail-closed Seccomp-BPF allowlist program for [`SandboxRole::ParserWorker`].
pub fn build_parser_allowlist_bpf(arch: SeccompArch) -> io::Result<Vec<SockFilter>> {
    build_syscall_match_bpf(
        arch,
        parser_worker_allowed_syscalls(arch),
        SECCOMP_RET_ALLOW,
        SECCOMP_RET_KILL_PROCESS,
    )
}

/// Builds the Seccomp-BPF denylist program for [`SandboxRole::Engine`], returning `EPERM`
/// for dangerous syscalls (`io_uring_*`, `execve*`, `ptrace`, `mount`, `bpf`, etc.).
pub fn build_engine_denylist_bpf(
    arch: SeccompArch,
    allow_child_exec: bool,
) -> io::Result<Vec<SockFilter>> {
    let denied = engine_denied_syscalls(arch, allow_child_exec);
    build_syscall_match_bpf(arch, &denied, SECCOMP_RET_ERRNO_EPERM, SECCOMP_RET_ALLOW)
}

/// Pure-Rust evaluator for our generated Seccomp-BPF programs (used in Miri and cross-OS tests).
#[cfg(test)]
pub(crate) fn eval_seccomp_bpf(program: &[SockFilter], arch: u32, nr: u32) -> Option<u32> {
    let mut pc = 0_usize;
    let mut reg_a = 0_u32;
    let mut steps = 0_usize;
    while steps <= program.len() {
        steps = steps.saturating_add(1);
        let insn = program.get(pc)?;
        match insn.code {
            BPF_LD_W_ABS => {
                reg_a = match insn.k {
                    SECCOMP_DATA_NR_OFFSET => nr,
                    SECCOMP_DATA_ARCH_OFFSET => arch,
                    _ => return None,
                };
                pc = pc.saturating_add(1);
            }
            BPF_JMP_JEQ_K => {
                let offset = if reg_a == insn.k { insn.jt } else { insn.jf };
                pc = pc.saturating_add(1).saturating_add(usize::from(offset));
            }
            BPF_JMP_JGE_K => {
                let offset = if reg_a >= insn.k { insn.jt } else { insn.jf };
                pc = pc.saturating_add(1).saturating_add(usize::from(offset));
            }
            BPF_RET_K => return Some(insn.k),
            _ => return None,
        }
    }
    None
}

/// Classifies the achieved Linux [`SandboxTier`] given Landlock ABI and seccomp installation state.
#[must_use]
pub fn classify_linux_tier(
    role: SandboxRole,
    landlock_abi: Option<u32>,
    seccomp_mode: Option<&'static str>,
) -> SandboxTier {
    match role {
        SandboxRole::ParserWorker => match (landlock_abi, seccomp_mode) {
            (Some(_), Some("allowlist")) => SandboxTier::Enforced,
            (None, Some("allowlist")) => SandboxTier::BestEffort,
            _ => SandboxTier::Degraded,
        },
        SandboxRole::Engine => match (landlock_abi, seccomp_mode) {
            (Some(_), Some("denylist")) => SandboxTier::Enforced,
            (_, Some("denylist")) | (Some(_), _) => SandboxTier::BestEffort,
            (None, _) => SandboxTier::Degraded,
        },
        SandboxRole::ExecLauncher | SandboxRole::Supervisor => {
            if landlock_abi.is_some() {
                SandboxTier::Enforced
            } else {
                SandboxTier::BestEffort
            }
        }
    }
}

/// Applies Linux Landlock + Seccomp-BPF sandboxing to the current process.
#[cfg(all(target_os = "linux", not(miri)))]
pub(crate) fn apply_linux_sandbox(policy: &SandboxPolicy) -> io::Result<SandboxReport> {
    platform::apply_linux_sandbox_impl(policy)
}

#[cfg(all(target_os = "linux", not(miri)))]
mod platform {
    use core::ffi::c_void;
    use std::ffi::CString;
    use std::io;
    use std::os::unix::ffi::OsStrExt as _;
    use std::path::Path;

    use super::{
        LANDLOCK_ACCESS_FS_EXECUTE, LANDLOCK_ACCESS_FS_READ_FILE, LANDLOCK_ACCESS_FS_TRUNCATE,
        LANDLOCK_ACCESS_FS_WRITE_FILE, SockFilter, build_engine_denylist_bpf,
        build_parser_allowlist_bpf, classify_linux_tier, handled_fs_mask_for_abi,
        landlock_ro_rights, landlock_rw_rights,
    };
    #[cfg(all(target_os = "linux", not(miri)))]
    use crate::sandbox::{SandboxPolicy, SandboxReport};
    use crate::sandbox::{SandboxRole, SandboxTier};

    // Identical across Linux `x86_64` and `aarch64` (`asm-generic/unistd.h`).
    const SYS_LANDLOCK_CREATE_RULESET: libc::c_long = 444;
    const SYS_LANDLOCK_ADD_RULE: libc::c_long = 445;
    const SYS_LANDLOCK_RESTRICT_SELF: libc::c_long = 446;

    const LANDLOCK_CREATE_RULESET_VERSION: u32 = 1 << 0;
    const LANDLOCK_RULE_PATH_BENEATH: u32 = 1;

    #[repr(C)]
    struct LandlockRulesetAttr {
        handled_access_fs: u64,
    }

    #[repr(C, packed)]
    struct LandlockPathBeneathAttr {
        allowed_access: u64,
        parent_fd: i32,
    }

    #[repr(C)]
    struct SockFprog {
        len: u16,
        filter: *const SockFilter,
    }

    struct OwnedFd(i32);

    impl Drop for OwnedFd {
        fn drop(&mut self) {
            if self.0 >= 0 {
                // SAFETY: `self.0` is an owned file descriptor opened by `open`/`syscall`.
                unsafe {
                    let _ = libc::close(self.0);
                }
            }
        }
    }

    fn probe_landlock_abi() -> Option<u32> {
        // SAFETY: Querying Landlock ABI version with `attr = NULL`, `size = 0`, and
        // `LANDLOCK_CREATE_RULESET_VERSION` performs no memory dereferences.
        let rc = unsafe {
            libc::syscall(
                SYS_LANDLOCK_CREATE_RULESET,
                core::ptr::null::<c_void>(),
                0_usize,
                LANDLOCK_CREATE_RULESET_VERSION,
            )
        };
        if rc >= 1 {
            u32::try_from(rc).ok()
        } else {
            None
        }
    }

    const FILE_ONLY_RIGHTS: u64 = LANDLOCK_ACCESS_FS_EXECUTE
        | LANDLOCK_ACCESS_FS_WRITE_FILE
        | LANDLOCK_ACCESS_FS_READ_FILE
        | LANDLOCK_ACCESS_FS_TRUNCATE;

    fn add_landlock_path_rule(ruleset_fd: i32, path: &Path, dir_rights: u64) -> io::Result<()> {
        let c_path = CString::new(path.as_os_str().as_bytes()).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "sandbox path contains interior NUL byte",
            )
        })?;
        // SAFETY: `c_path` is a NUL-terminated path string; `O_PATH | O_CLOEXEC` opens a path fd.
        let fd = unsafe { libc::open(c_path.as_ptr(), libc::O_PATH | libc::O_CLOEXEC) };
        if fd < 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ENOENT) {
                // Path does not exist yet on this host; skip cleanly so absent optional paths
                // do not abort confinement of the existing roots.
                return Ok(());
            }
            return Err(err);
        }
        let owned = OwnedFd(fd);

        // SAFETY: `libc::stat` is plain C storage populated by `fstat`.
        let mut st: libc::stat = unsafe { core::mem::zeroed() };
        // SAFETY: `owned.0` is a live fd and `st` is writable stack storage.
        if unsafe { libc::fstat(owned.0, &raw mut st) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let is_dir = (st.st_mode & libc::S_IFMT) == libc::S_IFDIR;
        let allowed_access = if is_dir {
            dir_rights
        } else {
            dir_rights & FILE_ONLY_RIGHTS
        };
        if allowed_access == 0 {
            return Ok(());
        }

        let attr = LandlockPathBeneathAttr {
            allowed_access,
            parent_fd: owned.0,
        };
        // SAFETY: `ruleset_fd` is a valid ruleset fd and `attr` is valid packed stack storage
        // matching `struct landlock_path_beneath_attr`.
        let rc = unsafe {
            libc::syscall(
                SYS_LANDLOCK_ADD_RULE,
                ruleset_fd,
                LANDLOCK_RULE_PATH_BENEATH,
                &raw const attr,
                0_u32,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    fn apply_landlock(policy: &SandboxPolicy) -> io::Result<Option<u32>> {
        let Some(abi) = probe_landlock_abi() else {
            return Ok(None);
        };
        let handled = handled_fs_mask_for_abi(abi);
        let ro_rights = landlock_ro_rights(abi);
        let rw_rights = landlock_rw_rights(abi);

        let attr = LandlockRulesetAttr {
            handled_access_fs: handled,
        };
        // SAFETY: `attr` points to initialized `LandlockRulesetAttr` of exact byte length.
        let ruleset_fd = unsafe {
            libc::syscall(
                SYS_LANDLOCK_CREATE_RULESET,
                &raw const attr,
                core::mem::size_of::<LandlockRulesetAttr>(),
                0_u32,
            )
        };
        if ruleset_fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let ruleset_i32 = i32::try_from(ruleset_fd)
            .map_err(|_| io::Error::other("Landlock ruleset fd overflow"))?;
        let ruleset = OwnedFd(ruleset_i32);

        for path in &policy.read_only_paths {
            add_landlock_path_rule(ruleset.0, path, ro_rights)?;
        }
        for path in &policy.read_write_paths {
            add_landlock_path_rule(ruleset.0, path, rw_rights)?;
        }

        // SAFETY: `ruleset.0` is a valid Landlock ruleset fd and `PR_SET_NO_NEW_PRIVS` was set.
        let rc = unsafe { libc::syscall(SYS_LANDLOCK_RESTRICT_SELF, ruleset.0, 0_u32) };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Some(abi))
    }

    fn set_no_new_privs() -> io::Result<()> {
        // SAFETY: `PR_SET_NO_NEW_PRIVS` takes scalar integer arguments only (`1, 0, 0, 0`).
        let rc = unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    fn install_seccomp_filter(filter: &[SockFilter]) -> io::Result<()> {
        let len = u16::try_from(filter.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "BPF program too long"))?;
        let prog = SockFprog {
            len,
            filter: filter.as_ptr(),
        };
        // SAFETY: `PR_SET_NO_NEW_PRIVS` is already active and `prog` references live `filter`
        // bytecode for the duration of `prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, ...)`.
        let rc = unsafe {
            libc::prctl(
                libc::PR_SET_SECCOMP,
                libc::SECCOMP_MODE_FILTER,
                &raw const prog,
                0,
                0,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    pub(super) fn apply_linux_sandbox_impl(policy: &SandboxPolicy) -> io::Result<SandboxReport> {
        let mut details: Vec<String> = Vec::new();
        if let Err(err) = set_no_new_privs() {
            if policy.fail_closed {
                return Err(err);
            }
            details.push(format!("PR_SET_NO_NEW_PRIVS failed: {err}"));
        }

        let mut landlock_abi = None;
        let need_landlock = policy.role == SandboxRole::ParserWorker
            || !policy.read_only_paths.is_empty()
            || !policy.read_write_paths.is_empty();
        if need_landlock {
            match apply_landlock(policy) {
                Ok(Some(abi)) => {
                    landlock_abi = Some(abi);
                    details.push(format!("landlock_abi={abi}"));
                }
                Ok(None) => details.push("landlock=unavailable".to_owned()),
                Err(err) => {
                    // Landlock absence or container restriction degrades gracefully unless no
                    // seccomp filter is available either.
                    details.push(format!("landlock_err={err}"));
                }
            }
        }

        let mut seccomp_mode = None;
        if let Some(arch) = super::SeccompArch::current() {
            match policy.role {
                SandboxRole::ParserWorker => {
                    let bpf = build_parser_allowlist_bpf(arch)?;
                    match install_seccomp_filter(&bpf) {
                        Ok(()) => {
                            seccomp_mode = Some("allowlist");
                            details.push("seccomp=allowlist".to_owned());
                        }
                        Err(err) => {
                            if policy.fail_closed {
                                return Err(err);
                            }
                            details.push(format!("seccomp_err={err}"));
                        }
                    }
                }
                SandboxRole::Engine => {
                    let bpf = build_engine_denylist_bpf(arch, policy.allow_child_exec)?;
                    match install_seccomp_filter(&bpf) {
                        Ok(()) => {
                            seccomp_mode = Some("denylist");
                            details.push("seccomp=denylist".to_owned());
                        }
                        Err(err) => {
                            if policy.fail_closed {
                                return Err(err);
                            }
                            details.push(format!("seccomp_err={err}"));
                        }
                    }
                }
                SandboxRole::ExecLauncher | SandboxRole::Supervisor => {}
            }
        } else {
            details.push("seccomp=unsupported_arch".to_owned());
            if policy.fail_closed && matches!(policy.role, SandboxRole::ParserWorker) {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "seccomp allowlist unsupported on this CPU architecture",
                ));
            }
        }

        let tier = classify_linux_tier(policy.role, landlock_abi, seccomp_mode);
        if policy.fail_closed && tier == SandboxTier::Degraded {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("fail-closed Linux sandbox degraded: {}", details.join("; ")),
            ));
        }

        Ok(SandboxReport {
            role: policy.role,
            tier,
            landlock_abi,
            seccomp_mode,
            job_object_applied: false,
            mitigations_applied: false,
            restricted_token_or_lpac: false,
            seatbelt_applied: false,
            detail: details.join("; "),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn miri_parser_allowlist_bpf_permits_safe_and_kills_blocked_syscalls() {
        for arch in [SeccompArch::X86_64, SeccompArch::Aarch64] {
            let Ok(bpf) = build_parser_allowlist_bpf(arch) else {
                panic!("parser allowlist BPF generation must succeed");
            };
            for &nr in parser_worker_allowed_syscalls(arch) {
                assert_eq!(
                    eval_seccomp_bpf(&bpf, arch.audit_arch(), nr),
                    Some(SECCOMP_RET_ALLOW),
                    "allowed syscall {nr} must pass on {arch:?}"
                );
            }
            // `socket` (41 on x86_64, 198 on aarch64) and `execve` (59 / 221) must be killed.
            let (socket_nr, execve_nr) = match arch {
                SeccompArch::X86_64 => (41, 59),
                SeccompArch::Aarch64 => (198, 221),
            };
            assert_eq!(
                eval_seccomp_bpf(&bpf, arch.audit_arch(), socket_nr),
                Some(SECCOMP_RET_KILL_PROCESS)
            );
            assert_eq!(
                eval_seccomp_bpf(&bpf, arch.audit_arch(), execve_nr),
                Some(SECCOMP_RET_KILL_PROCESS)
            );

            // Foreign architecture must also be killed immediately.
            let wrong_arch = match arch {
                SeccompArch::X86_64 => SeccompArch::Aarch64.audit_arch(),
                SeccompArch::Aarch64 => SeccompArch::X86_64.audit_arch(),
            };
            assert_eq!(
                eval_seccomp_bpf(&bpf, wrong_arch, 0),
                Some(SECCOMP_RET_KILL_PROCESS)
            );
        }
    }

    #[test]
    fn miri_engine_denylist_bpf_blocks_dangerous_and_allows_benign_syscalls() {
        for arch in [SeccompArch::X86_64, SeccompArch::Aarch64] {
            let Ok(bpf) = build_engine_denylist_bpf(arch, false) else {
                panic!("engine denylist BPF generation must succeed");
            };
            for nr in engine_denied_syscalls(arch, false) {
                assert_eq!(
                    eval_seccomp_bpf(&bpf, arch.audit_arch(), nr),
                    Some(SECCOMP_RET_ERRNO_EPERM),
                    "dangerous syscall {nr} must return EPERM on {arch:?}"
                );
            }
            // Normal read/write/io syscalls are allowed on Engine.
            let read_nr = match arch {
                SeccompArch::X86_64 => 0,
                SeccompArch::Aarch64 => 63,
            };
            assert_eq!(
                eval_seccomp_bpf(&bpf, arch.audit_arch(), read_nr),
                Some(SECCOMP_RET_ALLOW)
            );
            // x32 ABI syscalls (`nr >= __X32_SYSCALL_BIT`) must be killed on x86_64 so they
            // cannot bypass the Engine denylist (e.g. x32 execve/execveat/io_uring_setup).
            if matches!(arch, SeccompArch::X86_64) {
                for x32_nr in [
                    X32_SYSCALL_BIT,
                    X32_SYSCALL_BIT | 520, // x32 execve
                    X32_SYSCALL_BIT | 545, // x32 execveat
                    X32_SYSCALL_BIT | 425, // x32 io_uring_setup
                ] {
                    assert_eq!(
                        eval_seccomp_bpf(&bpf, arch.audit_arch(), x32_nr),
                        Some(SECCOMP_RET_KILL_PROCESS),
                        "x32 syscall 0x{x32_nr:08x} must be killed on x86_64"
                    );
                }
            }
        }
    }

    #[test]
    fn miri_linux_tier_classification() {
        assert_eq!(
            classify_linux_tier(SandboxRole::ParserWorker, Some(3), Some("allowlist")),
            SandboxTier::Enforced
        );
        assert_eq!(
            classify_linux_tier(SandboxRole::ParserWorker, None, Some("allowlist")),
            SandboxTier::BestEffort
        );
        assert_eq!(
            classify_linux_tier(SandboxRole::ParserWorker, None, None),
            SandboxTier::Degraded
        );
        assert_eq!(
            classify_linux_tier(SandboxRole::Engine, Some(2), Some("denylist")),
            SandboxTier::Enforced
        );
        assert_eq!(
            classify_linux_tier(SandboxRole::Engine, None, Some("denylist")),
            SandboxTier::BestEffort
        );
        assert_eq!(
            classify_linux_tier(SandboxRole::Engine, None, None),
            SandboxTier::Degraded
        );
    }

    #[test]
    fn miri_landlock_rw_rights_exclude_exec_fifo_sym_and_sock() {
        for abi in 1..=5 {
            let handled = handled_fs_mask_for_abi(abi);
            let rw = landlock_rw_rights(abi);
            let ro = landlock_ro_rights(abi);

            // All dangerous creation/exec bits remain in `handled` so Landlock enforces denial,
            // and none of them are granted on untrusted read-write download roots.
            for forbidden in [
                LANDLOCK_ACCESS_FS_EXECUTE,
                LANDLOCK_ACCESS_FS_MAKE_FIFO,
                LANDLOCK_ACCESS_FS_MAKE_SYM,
                LANDLOCK_ACCESS_FS_MAKE_SOCK,
                LANDLOCK_ACCESS_FS_MAKE_CHAR,
                LANDLOCK_ACCESS_FS_MAKE_BLOCK,
            ] {
                assert_ne!(
                    handled & forbidden,
                    0,
                    "abi {abi} must handle {forbidden:#x}"
                );
                assert_eq!(
                    rw & forbidden,
                    0,
                    "abi {abi} rw_rights must exclude {forbidden:#x}"
                );
            }

            // Expected RW operations stay intact per ABI.
            assert_ne!(rw & LANDLOCK_ACCESS_FS_READ_FILE, 0);
            assert_ne!(rw & LANDLOCK_ACCESS_FS_WRITE_FILE, 0);
            assert_ne!(rw & LANDLOCK_ACCESS_FS_MAKE_REG, 0);
            assert_ne!(rw & LANDLOCK_ACCESS_FS_MAKE_DIR, 0);
            assert_ne!(rw & LANDLOCK_ACCESS_FS_REMOVE_FILE, 0);
            assert_ne!(rw & LANDLOCK_ACCESS_FS_REMOVE_DIR, 0);
            assert_eq!(rw & LANDLOCK_ACCESS_FS_REFER != 0, abi >= 2);
            assert_eq!(rw & LANDLOCK_ACCESS_FS_TRUNCATE != 0, abi >= 3);

            // RO roots keep read + execute for system lib/bin paths.
            assert_ne!(ro & LANDLOCK_ACCESS_FS_READ_FILE, 0);
            assert_ne!(ro & LANDLOCK_ACCESS_FS_READ_DIR, 0);
            assert_ne!(ro & LANDLOCK_ACCESS_FS_EXECUTE, 0);
        }
    }
}
