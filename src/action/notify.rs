use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs;
use std::io;
use std::os::unix::ffi::OsStringExt;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use crate::action::dbus::{DbusAddress, DbusError, NotificationPayload, send_dbus_notification};
use crate::action::try_acquire_slot;
use crate::config::NotifyConfig;
use crate::logging::{Logger, sanitize_terminal_text};
use crate::sys::meminfo::MemorySnapshot;
use crate::sys::os::{
    Signal, effective_gid, effective_uid, set_thread_credentials, spawn_signal_masked_thread,
};
use crate::sys::proc::{list_pids, read_environ_raw, read_status};
use crate::sys::root::SysRoot;

const DBUS_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_NOTIFY_WORKERS: usize = 8;
const NOTIFY_THREAD_STACK_BYTES: usize = 256 * 1024;
const EMPTY_SESSION_CACHE_MAX_SECS: f64 = 5.0;

/// Discovered desktop user session capable of receiving D-Bus notifications.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct DesktopSession {
    pub uid: u32,
    pub gid: u32,
    pub address: DbusAddress,
}

/// Extract a Unix socket path or abstract name from `DBUS_SESSION_BUS_ADDRESS`.
pub fn parse_unix_dbus_address(addr: &str) -> Option<DbusAddress> {
    for entry in addr.split(';') {
        let Some(params) = entry.strip_prefix("unix:") else {
            continue;
        };
        for param in params.split(',') {
            if let Some(raw_path) = param.strip_prefix("path=")
                && !raw_path.is_empty()
            {
                let bytes = unescape_dbus_bytes(raw_path);
                if !bytes.is_empty() && !bytes.contains(&0) {
                    return Some(DbusAddress::Path(PathBuf::from(OsString::from_vec(bytes))));
                }
            }
            if let Some(raw_abs) = param.strip_prefix("abstract=")
                && !raw_abs.is_empty()
            {
                let bytes = unescape_dbus_bytes(raw_abs);
                if !bytes.is_empty() {
                    return Some(DbusAddress::Abstract(bytes));
                }
            }
        }
    }
    None
}

fn unescape_dbus_bytes(raw: &str) -> Vec<u8> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut idx = 0usize;
    while idx < bytes.len() {
        if bytes[idx] == b'%'
            && idx + 2 < bytes.len()
            && let Ok(hex) = std::str::from_utf8(&bytes[idx + 1..idx + 3])
            && let Ok(val) = u8::from_str_radix(hex, 16)
        {
            out.push(val);
            idx += 3;
            continue;
        }
        out.push(bytes[idx]);
        idx += 1;
    }
    out
}

/// Validate a Unix domain socket path is actually a socket owned by `expected_uid`.
pub fn is_valid_session_socket(path: &Path, expected_uid: u32) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    meta.file_type().is_socket() && meta.uid() == expected_uid
}

/// Discover active GUI desktop sessions (both Wayland and X11), capped to one session per UID.
pub fn discover_sessions(root: &SysRoot, self_euid: u32) -> Vec<DesktopSession> {
    let validate_sockets = root.is_system();

    if self_euid != 0 {
        let address = std::env::var("DBUS_SESSION_BUS_ADDRESS")
            .ok()
            .and_then(|addr| parse_unix_dbus_address(&addr))
            .filter(|addr| !validate_sockets || address_matches_uid(addr, self_euid))
            .or_else(|| {
                let fallback = PathBuf::from(format!("/run/user/{self_euid}/bus"));
                let ok = if validate_sockets {
                    is_valid_session_socket(&fallback, self_euid)
                } else {
                    fallback.exists()
                };
                ok.then_some(DbusAddress::Path(fallback))
            });

        return match address {
            Some(address) => vec![DesktopSession {
                uid: self_euid,
                gid: effective_gid(),
                address,
            }],
            None => Vec::new(),
        };
    }

    let Ok(pids) = list_pids(root) else {
        return Vec::new();
    };

    let mut sessions: BTreeMap<u32, DesktopSession> = BTreeMap::new();
    for pid in pids {
        let Ok(Some(env_bytes)) = read_environ_raw(root, pid) else {
            continue;
        };
        let Some(address) = extract_gui_bus_from_environ(&env_bytes) else {
            continue;
        };
        let Ok(Some(status)) = read_status(root, pid) else {
            continue;
        };
        if status.euid == 0 {
            continue;
        }
        if validate_sockets && !address_matches_uid(&address, status.euid) {
            continue;
        }

        let canonical_bus = matches!(
            &address,
            DbusAddress::Path(p) if p.as_os_str() == format!("/run/user/{}/bus", status.euid).as_str()
        );
        let candidate = DesktopSession {
            uid: status.euid,
            gid: status.egid,
            address,
        };
        match sessions.get_mut(&status.euid) {
            None => {
                sessions.insert(status.euid, candidate);
            }
            Some(existing) if canonical_bus => {
                *existing = candidate;
            }
            Some(_) => {}
        }
    }

    sessions.into_values().collect()
}

fn address_matches_uid(address: &DbusAddress, uid: u32) -> bool {
    match address {
        DbusAddress::Path(path) => is_valid_session_socket(path, uid),
        DbusAddress::Abstract(_) => true,
    }
}

fn is_allowed_user_home(home: &str) -> bool {
    if home == "/root"
        || home.starts_with("/root/")
        || home == "/nonexistent"
        || home == "/dev/null"
        || home == "/run"
        || home.starts_with("/run/")
        || home == "/var"
    {
        return false;
    }
    if home.starts_with("/var/") {
        return home.starts_with("/var/home/");
    }
    true
}

fn extract_gui_bus_from_environ(raw_environ: &[u8]) -> Option<DbusAddress> {
    let mut dbus_address: Option<DbusAddress> = None;
    let mut has_gui_display = false;

    for entry_bytes in raw_environ.split(|&byte| byte == 0) {
        if entry_bytes.is_empty() {
            continue;
        }
        let entry = String::from_utf8_lossy(entry_bytes);
        if let Some(home) = entry.strip_prefix("HOME=") {
            if !is_allowed_user_home(home) {
                return None;
            }
            continue;
        }
        if let Some(addr) = entry.strip_prefix("DBUS_SESSION_BUS_ADDRESS=") {
            if dbus_address.is_none() {
                dbus_address = parse_unix_dbus_address(addr);
            }
            continue;
        }
        if let Some(wayland) = entry.strip_prefix("WAYLAND_DISPLAY=") {
            if !wayland.is_empty() {
                has_gui_display = true;
            }
            continue;
        }
        if let Some(display) = entry.strip_prefix("DISPLAY=")
            && is_valid_x11_display(display)
        {
            has_gui_display = true;
        }
    }

    if has_gui_display { dbus_address } else { None }
}

pub(crate) fn is_valid_x11_display(display: &str) -> bool {
    let Some(rest) = display.strip_prefix(':') else {
        return false;
    };
    let (display_num, screen_num) = match rest.split_once('.') {
        Some((disp, screen)) => (disp, Some(screen)),
        None => (rest, None),
    };
    if display_num.is_empty() || !display_num.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    if let Some(screen) = screen_num
        && (screen.is_empty() || !screen.bytes().all(|b| b.is_ascii_digit()))
    {
        return false;
    }
    matches!(display_num.parse::<u32>(), Ok(num) if num < 10)
}

/// Cached, non-blocking desktop notifier using direct D-Bus Unix socket connections.
#[derive(Debug, Default)]
pub struct Notifier {
    cached_sessions: Vec<DesktopSession>,
    cache_updated_at: Option<Instant>,
    cache_stale: Arc<AtomicBool>,
    active_workers: Arc<AtomicUsize>,
}

impl Notifier {
    /// Create a new notifier with empty session cache.
    pub fn new() -> Self {
        Self::default()
    }

    /// Dispatch a desktop notification asynchronously to all discovered GUI sessions.
    pub fn notify(
        &mut self,
        root: &SysRoot,
        title: &str,
        body: &str,
        config: &NotifyConfig,
        logger: &Logger,
    ) {
        let now = Instant::now();
        let ttl_secs = if self.cached_sessions.is_empty() {
            config.env_cache_time_secs.min(EMPTY_SESSION_CACHE_MAX_SECS)
        } else {
            config.env_cache_time_secs
        };
        let force_refresh = self.cache_stale.swap(false, Ordering::AcqRel);
        let cache_expired = force_refresh
            || match self.cache_updated_at {
                None => true,
                Some(prev) => now.saturating_duration_since(prev).as_secs_f64() >= ttl_secs,
            };

        let cached_tag = if cache_expired {
            let started = Instant::now();
            self.cached_sessions = discover_sessions(root, effective_uid());
            self.cache_updated_at = Some(now);
            if config.debug_gui_notifications {
                logger.log(&format!(
                    "Discovered {} GUI session(s) in {}ms",
                    self.cached_sessions.len(),
                    started.elapsed().as_millis()
                ));
            }
            ""
        } else {
            " (cached)"
        };

        if config.debug_gui_notifications {
            logger.log(&format!(
                "Notification{cached_tag}: title={title:?}, body={body:?}, sessions={}",
                self.cached_sessions.len()
            ));
        }

        if self.cached_sessions.is_empty() {
            return;
        }

        let current_euid = effective_uid();
        let debug = config.debug_gui_notifications;
        for session in self.cached_sessions.clone() {
            let Some(guard) = try_acquire_slot(&self.active_workers, MAX_NOTIFY_WORKERS) else {
                logger.warn("Desktop notification skipped: worker limit reached");
                break;
            };

            let title_owned = title.to_owned();
            let body_owned = body.to_owned();
            let log_copy = *logger;
            let stale_flag = Arc::clone(&self.cache_stale);

            if let Err(err) = spawn_signal_masked_thread(
                format!("notify-{}", session.uid),
                NOTIFY_THREAD_STACK_BYTES,
                move || {
                    let _slot = guard;
                    if current_euid == 0
                        && session.uid != 0
                        && let Err(cred_err) = set_thread_credentials(session.uid, session.gid)
                    {
                        log_copy.warn(&format!(
                            "Failed dropping notify thread creds to uid {}: {cred_err}",
                            session.uid
                        ));
                        return;
                    }

                    let payload = NotificationPayload {
                        app_name: "oxihang",
                        icon: "dialog-warning",
                        summary: &title_owned,
                        body: &body_owned,
                        expire_timeout_ms: -1,
                    };

                    match send_dbus_notification(
                        &session.address,
                        session.uid,
                        &payload,
                        DBUS_TIMEOUT,
                    ) {
                        Ok(id) if debug => {
                            log_copy.log(&format!(
                                "D-Bus notification sent to uid {} (id={id})",
                                session.uid
                            ));
                        }
                        Ok(_) => {}
                        Err(err) => {
                            let should_invalidate = match &err {
                                DbusError::PeerUidMismatch { .. } | DbusError::AuthRejected(_) => {
                                    true
                                }
                                DbusError::Io(io_err) => matches!(
                                    io_err.kind(),
                                    io::ErrorKind::NotFound
                                        | io::ErrorKind::ConnectionRefused
                                        | io::ErrorKind::BrokenPipe
                                        | io::ErrorKind::TimedOut
                                        | io::ErrorKind::WouldBlock
                                ),
                                _ => false,
                            };
                            if should_invalidate {
                                stale_flag.store(true, Ordering::Release);
                            }
                            let safe_addr = sanitize_terminal_text(&session.address.to_string());
                            let safe_err = sanitize_terminal_text(&err.to_string());
                            log_copy.warn(&format!(
                                "D-Bus notification to uid {} ({safe_addr}) failed: {safe_err}",
                                session.uid
                            ));
                        }
                    }
                },
            ) {
                logger.warn(&format!("Failed spawning notification thread: {err}"));
            }
        }
    }
}

/// Format title and Pango-safe body for a signal-based corrective action notification.
pub fn format_signal_notification(
    signal: Signal,
    pid: u32,
    name: &str,
    hide_type: bool,
) -> (String, String) {
    let title = "System hang prevention".to_owned();
    let body = if hide_type {
        "Corrective action applied".to_owned()
    } else {
        let verb = match signal {
            Signal::Kill => "Killing",
            Signal::Term => "Terminating",
            other => other.as_str(),
        };
        format!("<b>{verb}</b> [{pid}] <b>{}</b>", sanitize_markup(name))
    };
    (title, body)
}

/// Format title and Pango-safe body for a custom soft command notification.
pub fn format_custom_action_notification(
    pid: u32,
    name: &str,
    command: &str,
    hide_type: bool,
) -> (String, String) {
    let title = "System hang prevention".to_owned();
    let body = if hide_type {
        "Corrective action applied".to_owned()
    } else {
        format!(
            "<b>Victim is</b> [{pid}] <b>{}</b>\nExecute command:\n<b>{}</b>",
            sanitize_markup(name),
            sanitize_markup(command)
        )
    };
    (title, body)
}

/// Format title and body for a low-memory desktop warning.
pub fn format_low_memory_warning(mem: &MemorySnapshot) -> (String, String) {
    let title = "Low memory".to_owned();
    let shmem_ratio = if mem.mem_total_kib == 0 {
        0.0
    } else {
        (mem.shmem_kib as f64) / (mem.mem_total_kib as f64)
    };
    let shmem_pct = (shmem_ratio * 100.0).round() as u64;
    let body = if shmem_ratio > 0.6 {
        format!("Save your unsaved data!\nClear tmpfs! Shmem: {shmem_pct}%")
    } else if shmem_ratio > 0.3 {
        format!("Save your unsaved data!\nClose unused apps!\nClear tmpfs! Shmem: {shmem_pct}%")
    } else {
        "Save your unsaved data!\nClose unused apps!".to_owned()
    };
    (title, body)
}

fn sanitize_markup(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '\n' | '\r' | '\t' => out.push(' '),
            c if c.is_control() => out.push('?'),
            c => out.push(c),
        }
    }
    out
}
