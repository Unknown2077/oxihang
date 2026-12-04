use std::fmt;
use std::io;
use std::os::fd::RawFd;
use std::sync::Mutex;
use std::sync::atomic::{AtomicI32, Ordering};
use std::time::{Duration, Instant};

use thiserror::Error;

use crate::sys::proc::read_stat;
use crate::sys::root::SysRoot;

static RECEIVED_SIGNAL: AtomicI32 = AtomicI32::new(0);
static WAKE_PIPE_INIT: Mutex<()> = Mutex::new(());
static WAKE_PIPE_READ: AtomicI32 = AtomicI32::new(-1);
static WAKE_PIPE_WRITE: AtomicI32 = AtomicI32::new(-1);

/// POSIX signals used for victim termination and daemon lifecycle.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Signal {
    Term,
    Kill,
    Int,
    Quit,
    Hup,
}

impl Signal {
    /// Convert to raw `libc` signal number.
    pub fn as_raw(self) -> libc::c_int {
        match self {
            Self::Term => libc::SIGTERM,
            Self::Kill => libc::SIGKILL,
            Self::Int => libc::SIGINT,
            Self::Quit => libc::SIGQUIT,
            Self::Hup => libc::SIGHUP,
        }
    }

    /// Convert from raw `libc` signal number if recognized.
    pub fn from_raw(raw: libc::c_int) -> Option<Self> {
        match raw {
            libc::SIGTERM => Some(Self::Term),
            libc::SIGKILL => Some(Self::Kill),
            libc::SIGINT => Some(Self::Int),
            libc::SIGQUIT => Some(Self::Quit),
            libc::SIGHUP => Some(Self::Hup),
            _ => None,
        }
    }

    /// Signal name string (e.g. `"SIGTERM"`).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Term => "SIGTERM",
            Self::Kill => "SIGKILL",
            Self::Int => "SIGINT",
            Self::Quit => "SIGQUIT",
            Self::Hup => "SIGHUP",
        }
    }
}

impl fmt::Display for Signal {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Errors when delivering a signal to a victim process.
#[derive(Debug, Error)]
pub enum SignalError {
    #[error("process does not exist or PID was reused")]
    ProcessGone,
    #[error("permission denied sending signal")]
    PermissionDenied,
    #[error("OS error sending signal: {0}")]
    Other(#[from] io::Error),
}

struct OwnedPidFd(RawFd);

impl Drop for OwnedPidFd {
    fn drop(&mut self) {
        // SAFETY: `self.0` is an open file descriptor owned by this wrapper.
        unsafe {
            libc::close(self.0);
        }
    }
}

/// Lock current memory mappings into RAM to avoid paging during OOM conditions.
pub fn lock_memory() -> Result<(), io::Error> {
    // SAFETY: `mlockall` operates process-wide without pointer dereferencing.
    let res = unsafe { libc::mlockall(libc::MCL_CURRENT | libc::MCL_FUTURE | libc::MCL_ONFAULT) };
    if res == 0 {
        return Ok(());
    }

    let first_err = io::Error::last_os_error();
    if first_err.raw_os_error() == Some(libc::EINVAL) {
        // Older kernels lack MCL_ONFAULT; avoid MCL_FUTURE so full thread stacks aren't faulted.
        // SAFETY: valid flag bitmask for mlockall.
        let fallback = unsafe { libc::mlockall(libc::MCL_CURRENT) };
        if fallback == 0 {
            return Ok(());
        }
        return Err(io::Error::last_os_error());
    }

    Err(first_err)
}

/// Write `-1000` to `/proc/self/oom_score_adj` so the kernel OOM killer spares `oxihang`.
pub fn protect_self_from_oom() -> io::Result<()> {
    const PATH: &str = "/proc/self/oom_score_adj";
    if let Ok(current) = std::fs::read_to_string(PATH)
        && current.trim() == "-1000"
    {
        return Ok(());
    }
    std::fs::write(PATH, b"-1000\n")
}

/// Kernel scheduler clock ticks per second (`USER_HZ`).
pub fn clock_ticks_per_sec() -> u64 {
    // SAFETY: valid sysconf name.
    let val = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
    if val > 0 { val as u64 } else { 100 }
}

/// Current process ID.
pub fn current_pid() -> u32 {
    // SAFETY: `getpid` is always safe and succeeds.
    unsafe { libc::getpid() as u32 }
}

/// Effective user ID of the current process.
pub fn effective_uid() -> u32 {
    // SAFETY: `geteuid` is always safe and succeeds.
    unsafe { libc::geteuid() }
}

/// Effective group ID of the current process.
pub fn effective_gid() -> u32 {
    // SAFETY: `getegid` is always safe and succeeds.
    unsafe { libc::getegid() }
}

#[cfg(any(
    target_arch = "x86",
    target_arch = "arm",
    target_arch = "sparc",
    target_arch = "m68k"
))]
mod cred_syscalls {
    pub const SETGROUPS: libc::c_long = libc::SYS_setgroups32;
    pub const SETRESGID: libc::c_long = libc::SYS_setresgid32;
    pub const SETRESUID: libc::c_long = libc::SYS_setresuid32;
}

#[cfg(not(any(
    target_arch = "x86",
    target_arch = "arm",
    target_arch = "sparc",
    target_arch = "m68k"
)))]
mod cred_syscalls {
    pub const SETGROUPS: libc::c_long = libc::SYS_setgroups;
    pub const SETRESGID: libc::c_long = libc::SYS_setresgid;
    pub const SETRESUID: libc::c_long = libc::SYS_setresuid;
}

/// Permanently drop ONLY the calling thread's UID, GID, and supplementary groups via raw Linux syscalls.
///
/// Uses raw Linux syscalls directly instead of glibc wrappers so `SO_PEERCRED` and capabilities
/// drop only on the notification worker thread.
pub fn set_thread_credentials(uid: u32, gid: u32) -> io::Result<()> {
    if uid == u32::MAX || gid == u32::MAX {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid uid or gid (u32::MAX)",
        ));
    }

    // SAFETY: Clear supplementary groups only on the calling thread.
    let groups_res = unsafe {
        libc::syscall(
            cred_syscalls::SETGROUPS,
            0 as libc::c_long,
            std::ptr::null::<libc::gid_t>(),
        )
    };
    if groups_res != 0 {
        return Err(io::Error::last_os_error());
    }

    let gid_arg = gid as libc::c_long;
    // SAFETY: Drop r/e/sgid on the calling thread via raw Linux syscall.
    let gid_res = unsafe { libc::syscall(cred_syscalls::SETRESGID, gid_arg, gid_arg, gid_arg) };
    if gid_res != 0 {
        return Err(io::Error::last_os_error());
    }

    let uid_arg = uid as libc::c_long;
    // SAFETY: Drop r/e/suid on the calling thread via raw Linux syscall.
    let uid_res = unsafe { libc::syscall(cred_syscalls::SETRESUID, uid_arg, uid_arg, uid_arg) };
    if uid_res != 0 {
        return Err(io::Error::last_os_error());
    }

    if effective_uid() != uid || effective_gid() != gid {
        return Err(io::Error::other("credential drop verification failed"));
    }

    Ok(())
}

/// Total user + system CPU time consumed by this process in seconds.
pub fn process_cpu_time_secs() -> f64 {
    // SAFETY: `rusage` is a plain C struct zero-initialized before passing to `getrusage`.
    let mut usage: libc::rusage = unsafe { std::mem::zeroed() };
    // SAFETY: `usage` points to a valid mutable `libc::rusage` with `RUSAGE_SELF`.
    if unsafe { libc::getrusage(libc::RUSAGE_SELF, &mut usage) } != 0 {
        return 0.0;
    }
    let user = (usage.ru_utime.tv_sec as f64) + (usage.ru_utime.tv_usec as f64) / 1_000_000.0;
    let sys = (usage.ru_stime.tv_sec as f64) + (usage.ru_stime.tv_usec as f64) / 1_000_000.0;
    (user + sys).max(0.0)
}

/// Verify process identity via `starttime` and send `signal` via `pidfd` (or `kill` fallback).
pub fn send_signal_verified(
    root: &SysRoot,
    pid: u32,
    expected_starttime: u64,
    signal: Signal,
) -> Result<(), SignalError> {
    if pid <= 1 {
        return Err(SignalError::ProcessGone);
    }
    let Ok(pid_t) = libc::pid_t::try_from(pid) else {
        return Err(SignalError::ProcessGone);
    };

    // Attempt race-free pidfd_open first, then validate starttime before signaling.
    // SAFETY: `SYS_pidfd_open` accepts (pid, flags) as c_long and returns a new fd or -1.
    let raw_pidfd = unsafe {
        libc::syscall(
            libc::SYS_pidfd_open,
            pid_t as libc::c_long,
            0 as libc::c_long,
        )
    };
    if raw_pidfd >= 0 {
        let pidfd = OwnedPidFd(raw_pidfd as RawFd);
        verify_starttime(root, pid, expected_starttime)?;
        // SAFETY: `pidfd.0` is a valid pidfd; siginfo pointer is null; flags is 0.
        let send_res = unsafe {
            libc::syscall(
                libc::SYS_pidfd_send_signal,
                pidfd.0 as libc::c_long,
                signal.as_raw() as libc::c_long,
                std::ptr::null::<libc::siginfo_t>(),
                0 as libc::c_long,
            )
        };
        if send_res == 0 {
            return Ok(());
        }
        return Err(map_signal_errno(io::Error::last_os_error()));
    }

    let open_err = io::Error::last_os_error();
    if open_err.raw_os_error() != Some(libc::ENOSYS) {
        return Err(map_signal_errno(open_err));
    }

    // Fallback for kernels older than 5.3 without pidfd_open.
    verify_starttime(root, pid, expected_starttime)?;
    // SAFETY: valid pid and signal number.
    let kill_res = unsafe { libc::kill(pid_t, signal.as_raw()) };
    if kill_res == 0 {
        Ok(())
    } else {
        Err(map_signal_errno(io::Error::last_os_error()))
    }
}

fn verify_starttime(root: &SysRoot, pid: u32, expected_starttime: u64) -> Result<(), SignalError> {
    match read_stat(root, pid)? {
        Some(stat) if stat.starttime_ticks == expected_starttime => Ok(()),
        _ => Err(SignalError::ProcessGone),
    }
}

fn map_signal_errno(err: io::Error) -> SignalError {
    match err.raw_os_error() {
        Some(libc::ESRCH) => SignalError::ProcessGone,
        Some(libc::EPERM) => SignalError::PermissionDenied,
        _ => SignalError::Other(err),
    }
}

fn drain_wake_pipe(rfd: RawFd) {
    let mut buf = [0u8; 64];
    loop {
        // SAFETY: `rfd` is a valid non-blocking pipe read fd; `buf` is stack-allocated.
        let n = unsafe { libc::read(rfd, buf.as_mut_ptr().cast::<libc::c_void>(), buf.len()) };
        if n > 0 {
            continue;
        }
        if n < 0 && io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
            continue;
        }
        break;
    }
}

fn ensure_wake_pipe() -> Result<(), io::Error> {
    let _guard = WAKE_PIPE_INIT
        .lock()
        .unwrap_or_else(|poison| poison.into_inner());
    let existing_rfd = WAKE_PIPE_READ.load(Ordering::Acquire);
    let existing_wfd = WAKE_PIPE_WRITE.load(Ordering::Acquire);
    if existing_rfd >= 0 && existing_wfd >= 0 {
        drain_wake_pipe(existing_rfd);
        return Ok(());
    }

    let mut fds = [-1 as libc::c_int; 2];
    // SAFETY: `fds` is a valid 2-element array populated by `pipe2`.
    if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_NONBLOCK | libc::O_CLOEXEC) } != 0 {
        return Err(io::Error::last_os_error());
    }
    WAKE_PIPE_READ.store(fds[0], Ordering::Release);
    WAKE_PIPE_WRITE.store(fds[1], Ordering::Release);
    Ok(())
}

extern "C" fn handle_shutdown_signal(sig: libc::c_int) {
    // Only async-signal-safe operations are permitted here.
    RECEIVED_SIGNAL.store(sig, Ordering::Release);
    let wfd = WAKE_PIPE_WRITE.load(Ordering::Acquire);
    if wfd >= 0 {
        // Preserve caller `errno` across async-signal `write`.
        // SAFETY: `__errno_location` returns valid per-thread TLS on Linux.
        let saved_errno = unsafe { *libc::__errno_location() };
        let byte: u8 = 1;
        // SAFETY: `wfd` is an open non-blocking pipe write fd; `byte` is a 1-byte stack buffer.
        unsafe {
            let _ = libc::write(wfd, (&raw const byte).cast::<libc::c_void>(), 1);
            *libc::__errno_location() = saved_errno;
        }
    }
}

/// Install non-restarting signal handlers and a self-pipe wake mechanism for shutdown signals.
pub fn install_shutdown_handlers() -> Result<(), io::Error> {
    ensure_wake_pipe()?;
    RECEIVED_SIGNAL.store(0, Ordering::Release);
    let signals = [Signal::Term, Signal::Int, Signal::Quit, Signal::Hup];

    // SAFETY: `sigaction` struct is zero-initialized and populated with a valid C handler.
    unsafe {
        let mut action: libc::sigaction = std::mem::zeroed();
        action.sa_sigaction = handle_shutdown_signal as *const () as usize;
        libc::sigemptyset(&mut action.sa_mask);
        // Deliberately omit SA_RESTART so blocking syscalls wake immediately on signal arrival.
        action.sa_flags = 0;

        for signal in signals {
            if libc::sigaction(signal.as_raw(), &action, std::ptr::null_mut()) != 0 {
                return Err(io::Error::last_os_error());
            }
        }
    }

    Ok(())
}

/// Return the shutdown signal received, if any.
pub fn received_signal() -> Option<Signal> {
    let raw = RECEIVED_SIGNAL.load(Ordering::Acquire);
    if raw == 0 {
        None
    } else {
        Signal::from_raw(raw)
    }
}

/// Spawn a worker thread with shutdown signals masked so process-directed signals wake the main loop.
pub fn spawn_signal_masked_thread<F>(
    name: String,
    stack_size: usize,
    f: F,
) -> io::Result<std::thread::JoinHandle<()>>
where
    F: FnOnce() + Send + 'static,
{
    // SAFETY: `sigset_t` structures are initialized via `sigemptyset` and `pthread_sigmask`.
    unsafe {
        let mut block_set: libc::sigset_t = std::mem::zeroed();
        let mut prev_set: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut block_set);
        for sig in [Signal::Term, Signal::Int, Signal::Quit, Signal::Hup] {
            libc::sigaddset(&mut block_set, sig.as_raw());
        }
        let rc = libc::pthread_sigmask(libc::SIG_BLOCK, &block_set, &mut prev_set);
        if rc != 0 {
            return Err(io::Error::from_raw_os_error(rc));
        }
        let spawned = std::thread::Builder::new()
            .name(name)
            .stack_size(stack_size)
            .spawn(f);
        let _ = libc::pthread_sigmask(libc::SIG_SETMASK, &prev_set, std::ptr::null_mut());
        spawned
    }
}

/// Sleep up to `duration`, waking immediately on shutdown signals via self-pipe `ppoll`.
pub fn interruptible_sleep(duration: Duration) {
    if duration.is_zero() || received_signal().is_some() {
        return;
    }
    let deadline = Instant::now().checked_add(duration);
    let max_secs = libc::time_t::MAX as u64;
    let rfd = WAKE_PIPE_READ.load(Ordering::Acquire);

    loop {
        if received_signal().is_some() {
            return;
        }
        let remaining = match deadline {
            Some(dl) => dl.saturating_duration_since(Instant::now()),
            None => duration,
        };
        if remaining.is_zero() {
            return;
        }
        let ts = libc::timespec {
            tv_sec: remaining.as_secs().min(max_secs) as libc::time_t,
            tv_nsec: remaining.subsec_nanos() as libc::c_long,
        };

        if rfd >= 0 {
            let mut pfd = libc::pollfd {
                fd: rfd,
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: `pfd` and `ts` are valid stack values for `ppoll`.
            let rc = unsafe { libc::ppoll(&raw mut pfd, 1, &raw const ts, std::ptr::null()) };
            if rc == 0 {
                return;
            }
            if rc > 0 {
                if (pfd.revents & libc::POLLIN) != 0 {
                    if received_signal().is_some() {
                        return;
                    }
                    drain_wake_pipe(rfd);
                    continue;
                }
                if (pfd.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL)) != 0 {
                    return;
                }
            } else if io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                continue;
            } else {
                return;
            }
        } else {
            // SAFETY: `ts` is a valid initialized timespec.
            let rc =
                unsafe { libc::ppoll(std::ptr::null_mut(), 0, &raw const ts, std::ptr::null()) };
            if rc != 0 && io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return;
        }
    }
}
