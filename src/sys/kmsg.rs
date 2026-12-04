use std::fs::{File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom};
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use crate::logging::{Logger, sanitize_terminal_text};
use crate::sys::os::spawn_signal_masked_thread;

const KMSG_POLL_TIMEOUT_MS: libc::c_int = 50;
const KMSG_THREAD_STACK_BYTES: usize = 256 * 1024;

/// Kernel OOM-related message variants recognized in `/dev/kmsg`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KmsgOomEvent {
    OutOfMemoryKill,
    OomReaper,
    CgroupOomGroupKill,
    InvokedOomKiller,
}

impl KmsgOomEvent {
    /// Statistics label matching `nohang` action counters.
    pub fn stat_label(self) -> &'static str {
        match self {
            Self::OutOfMemoryKill => "kmsg: Out of memory: Kill",
            Self::OomReaper => "kmsg: oom_reaper: reaped process",
            Self::CgroupOomGroupKill => "killed due to memory.oom.group set",
            Self::InvokedOomKiller => "kmsg: invoked oom-killer",
        }
    }
}

/// Parsed OOM record from `/dev/kmsg`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KmsgRecord<'a> {
    pub priority: u8,
    pub timestamp_us: u64,
    pub event: KmsgOomEvent,
    pub message: &'a str,
}

/// Parse a raw `/dev/kmsg` record line (`prio,seq,timestamp_us,flags;message`).
pub fn parse_kmsg_line(line: &str) -> Option<KmsgRecord<'_>> {
    let trimmed = line.trim_end_matches(['\r', '\n']);
    let (header, message) = trimmed.split_once(';')?;
    let mut header_parts = header.split(',');
    let priority = header_parts.next()?.parse::<u8>().ok()?;
    let _seq = header_parts.next()?;
    let timestamp_us = header_parts.next()?.parse::<u64>().ok()?;

    let event = match priority {
        3 if message.contains("ut of memory: Kill") => KmsgOomEvent::OutOfMemoryKill,
        6 if message.starts_with("oom_reaper: reaped process ") => KmsgOomEvent::OomReaper,
        6 if message.contains("killed due to memory.oom.group set") => {
            KmsgOomEvent::CgroupOomGroupKill
        }
        4 if message.contains(" invoked oom-killer: ") => KmsgOomEvent::InvokedOomKiller,
        _ => return None,
    };

    Some(KmsgRecord {
        priority,
        timestamp_us,
        event,
        message,
    })
}

/// Counts of `/dev/kmsg` events drained by the main monitor loop.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct KmsgEventDelta {
    pub oom_kill: u64,
    pub oom_reaper: u64,
    pub cgroup_oom: u64,
    pub invoked_oom: u64,
}

/// Lock-free shared state updated by the `/dev/kmsg` watcher thread.
#[derive(Debug)]
pub struct KmsgState {
    base: Instant,
    last_oom_ns: AtomicU64,
    last_action_ns: AtomicU64,
    oom_kill_count: AtomicU64,
    oom_reaper_count: AtomicU64,
    cgroup_oom_count: AtomicU64,
    invoked_oom_count: AtomicU64,
    stop: AtomicBool,
}

impl KmsgState {
    /// Create a new `KmsgState` anchored at monotonic instant `base`.
    pub fn new(base: Instant) -> Self {
        Self {
            base,
            last_oom_ns: AtomicU64::new(0),
            last_action_ns: AtomicU64::new(0),
            oom_kill_count: AtomicU64::new(0),
            oom_reaper_count: AtomicU64::new(0),
            cgroup_oom_count: AtomicU64::new(0),
            invoked_oom_count: AtomicU64::new(0),
            stop: AtomicBool::new(false),
        }
    }

    /// Record an observed kernel OOM event and update timestamps/counters.
    pub fn record_event(&self, event: KmsgOomEvent, elapsed_ns: u64) {
        let encoded = elapsed_ns.saturating_add(1);
        self.last_action_ns.store(encoded, Ordering::Release);
        match event {
            KmsgOomEvent::OutOfMemoryKill => {
                self.last_oom_ns.store(encoded, Ordering::Release);
                self.oom_kill_count.fetch_add(1, Ordering::AcqRel);
            }
            KmsgOomEvent::OomReaper => {
                self.oom_reaper_count.fetch_add(1, Ordering::AcqRel);
            }
            KmsgOomEvent::CgroupOomGroupKill => {
                self.last_oom_ns.store(encoded, Ordering::Release);
                self.cgroup_oom_count.fetch_add(1, Ordering::AcqRel);
            }
            KmsgOomEvent::InvokedOomKiller => {
                self.last_oom_ns.store(encoded, Ordering::Release);
                self.invoked_oom_count.fetch_add(1, Ordering::AcqRel);
            }
        }
    }

    /// Seconds elapsed since the last kernel OOM event, if any occurred.
    pub fn elapsed_since_last_oom(&self, now: Instant) -> Option<f64> {
        let raw = self.last_oom_ns.load(Ordering::Acquire);
        if raw == 0 {
            return None;
        }
        let recorded_ns = raw - 1;
        let now_ns = now.saturating_duration_since(self.base).as_nanos() as u64;
        Some(now_ns.saturating_sub(recorded_ns) as f64 / 1_000_000_000.0)
    }

    /// Return `true` when no recent kernel OOM occurred within `post_oom_delay_secs`.
    pub fn is_post_oom_delay_exceeded(&self, now: Instant, post_oom_delay_secs: f64) -> bool {
        match self.elapsed_since_last_oom(now) {
            Some(elapsed) => elapsed >= post_oom_delay_secs,
            None => true,
        }
    }

    /// Timestamp of the most recent kernel OOM event for PSI post-action delay sync.
    pub fn last_action_instant(&self) -> Option<Instant> {
        let raw = self.last_action_ns.load(Ordering::Acquire);
        if raw == 0 {
            None
        } else {
            self.base.checked_add(Duration::from_nanos(raw - 1))
        }
    }

    /// Atomically drain pending kmsg event counters for main-loop statistics/notifications.
    pub fn drain_event_counts(&self) -> KmsgEventDelta {
        KmsgEventDelta {
            oom_kill: self.oom_kill_count.swap(0, Ordering::AcqRel),
            oom_reaper: self.oom_reaper_count.swap(0, Ordering::AcqRel),
            cgroup_oom: self.cgroup_oom_count.swap(0, Ordering::AcqRel),
            invoked_oom: self.invoked_oom_count.swap(0, Ordering::AcqRel),
        }
    }

    /// Signal the background `/dev/kmsg` watcher thread to stop.
    pub fn request_stop(&self) {
        self.stop.store(true, Ordering::Release);
    }
}

/// Seek `/dev/kmsg` past existing boot logs and spawn a non-blocking read-only watcher thread.
pub fn start_kmsg_watcher(
    path: &Path,
    state: Arc<KmsgState>,
    debug_kmsg: bool,
    logger: Logger,
) -> Option<JoinHandle<()>> {
    let mut reader = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(path)
    {
        Ok(file) => file,
        Err(err) => {
            logger.warn(&format!(
                "cannot open {} for reading: {err}",
                path.display()
            ));
            return None;
        }
    };
    if let Err(err) = reader.seek(SeekFrom::End(0))
        && err.raw_os_error() != Some(libc::ESPIPE)
    {
        logger.warn(&format!("cannot seek {} to end: {err}", path.display()));
    }

    match spawn_signal_masked_thread(
        "kmsg-watcher".to_owned(),
        KMSG_THREAD_STACK_BYTES,
        move || {
            logger.log("Checking kmsg for OOM events has started");
            run_kmsg_loop(reader, state, debug_kmsg, logger);
        },
    ) {
        Ok(handle) => Some(handle),
        Err(err) => {
            logger.warn(&format!("failed spawning kmsg-watcher thread: {err}"));
            None
        }
    }
}

fn run_kmsg_loop(mut reader: File, state: Arc<KmsgState>, debug_kmsg: bool, logger: Logger) {
    let mut buf = [0u8; 8192];
    let mut broken_pipe = false;

    while !state.stop.load(Ordering::Acquire) {
        match read_kmsg_record(&mut reader, &mut buf, &state.stop) {
            ReadOutcome::Stop => return,
            ReadOutcome::Eof => {
                logger.warn("kmsg: EOF reached on /dev/kmsg; watcher stopping");
                return;
            }
            ReadOutcome::Timeout => continue,
            ReadOutcome::Overrun => {
                if !broken_pipe {
                    logger.warn("kmsg: ring buffer overrun (EPIPE), some messages lost");
                    broken_pipe = true;
                }
                continue;
            }
            ReadOutcome::Error(err) => {
                logger.warn(&format!("kmsg watcher stopped due to I/O error: {err}"));
                return;
            }
            ReadOutcome::Record(len) => {
                if broken_pipe {
                    broken_pipe = false;
                }
                let line = String::from_utf8_lossy(&buf[..len]);
                let trimmed = line.trim_end_matches(['\r', '\n']);

                if let Some(record) = parse_kmsg_line(trimmed) {
                    // Use live monotonic read instant so suspend/resume cannot skew kernel printk clocks.
                    let elapsed_ns = state.base.elapsed().as_nanos().min(u64::MAX as u128) as u64;
                    state.record_event(record.event, elapsed_ns);
                    if debug_kmsg {
                        logger.log(&format!("debug kmsg: {}", sanitize_terminal_text(trimmed)));
                    }
                    logger.log(&format!("kmsg: {}", sanitize_terminal_text(record.message)));
                }
            }
        }
    }
}

enum ReadOutcome {
    Record(usize),
    Timeout,
    Overrun,
    Eof,
    Stop,
    Error(io::Error),
}

fn read_kmsg_record(reader: &mut File, buf: &mut [u8], stop: &AtomicBool) -> ReadOutcome {
    loop {
        if stop.load(Ordering::Acquire) {
            return ReadOutcome::Stop;
        }
        match reader.read(buf) {
            Ok(0) => return ReadOutcome::Eof,
            Ok(bytes) => return ReadOutcome::Record(bytes),
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                if !poll_readable(reader.as_raw_fd()) {
                    return ReadOutcome::Timeout;
                }
            }
            Err(err) if err.raw_os_error() == Some(libc::EPIPE) => return ReadOutcome::Overrun,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return ReadOutcome::Error(err),
        }
    }
}

fn poll_readable(fd: libc::c_int) -> bool {
    let mut fds = [libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    }];
    // SAFETY: `fds` points to a valid single-element pollfd array.
    let res = unsafe { libc::poll(fds.as_mut_ptr(), 1, KMSG_POLL_TIMEOUT_MS) };
    res > 0 && (fds[0].revents & (libc::POLLIN | libc::POLLERR | libc::POLLHUP)) != 0
}
