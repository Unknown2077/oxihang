use std::fs::{self, File};
use std::io::{self, Read};
use std::path::Path;

use crate::sys::os::clock_ticks_per_sec;
use crate::sys::root::SysRoot;

const MAX_PROC_META_BYTES: usize = 64 * 1024;
const MAX_PROC_TEXT_BYTES: usize = 256 * 1024;

/// Unique process identity resistant to PID reuse.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ProcessId {
    pub pid: u32,
    pub starttime_ticks: u64,
}

/// Selected fields parsed from `/proc/<pid>/stat`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProcessStat {
    pub state: char,
    pub session_id: u32,
    pub starttime_ticks: u64,
}

/// Process attributes parsed in one pass from `/proc/<pid>/status`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessStatus {
    pub name: String,
    pub state: char,
    pub ppid: u32,
    pub euid: u32,
    pub egid: u32,
    pub vm_size_kib: u64,
    pub vm_rss_kib: u64,
    pub vm_swap_kib: u64,
    pub rss_anon_kib: Option<u64>,
    pub rss_file_kib: Option<u64>,
    pub rss_shmem_kib: Option<u64>,
}

/// Extracted cgroup v1 and v2 paths for a process.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CgroupInfo {
    pub v1: String,
    pub v2: String,
}

/// List all numeric PID entries currently under `<proc>`.
pub fn list_pids(root: &SysRoot) -> io::Result<Vec<u32>> {
    let entries = fs::read_dir(root.proc_dir())?;
    let mut pids = Vec::with_capacity(256);
    for entry in entries.flatten() {
        let name = entry.file_name();
        if let Some(name_str) = name.to_str()
            && let Ok(pid) = name_str.parse::<u32>()
        {
            pids.push(pid);
        }
    }
    Ok(pids)
}

/// Read `<proc>/<pid>/oom_score`, returning `Ok(None)` if the process disappeared.
pub fn read_oom_score(root: &SysRoot, pid: u32) -> io::Result<Option<i32>> {
    read_pid_i32(root, pid, "oom_score")
}

/// Read `<proc>/<pid>/oom_score_adj`, returning `Ok(None)` if the process disappeared.
pub fn read_oom_score_adj(root: &SysRoot, pid: u32) -> io::Result<Option<i32>> {
    read_pid_i32(root, pid, "oom_score_adj")
}

/// Read `<proc>/<pid>/comm` (process name), returning `Ok(None)` if disappeared.
pub fn read_comm(root: &SysRoot, pid: u32) -> io::Result<Option<String>> {
    let Some(bytes) = read_pid_bytes(root, pid, "comm", false)? else {
        return Ok(None);
    };
    let text = String::from_utf8_lossy(&bytes);
    Ok(Some(text.strip_suffix('\n').unwrap_or(&text).to_owned()))
}

/// Read and parse `<proc>/<pid>/stat`.
pub fn read_stat(root: &SysRoot, pid: u32) -> io::Result<Option<ProcessStat>> {
    let Some(bytes) = read_pid_bytes(root, pid, "stat", false)? else {
        return Ok(None);
    };
    let text = String::from_utf8_lossy(&bytes);
    Ok(parse_stat_line(&text))
}

/// Parse `/proc/<pid>/stat` safely even when `comm` contains spaces or parentheses.
pub fn parse_stat_line(line: &str) -> Option<ProcessStat> {
    let close_paren_idx = line.rfind(')')?;
    let after_comm = line.get(close_paren_idx + 1..)?;
    let mut fields = after_comm.split_ascii_whitespace();

    // After "(comm)": 0=state, 1=ppid, 2=pgrp, 3=session, ..., 19=starttime.
    let state = fields.next()?.chars().next()?;
    let _ppid = fields.next()?;
    let _pgrp = fields.next()?;
    let session_id = fields.next()?.parse::<u32>().ok()?;
    let starttime_ticks = fields.nth(15)?.parse::<u64>().ok()?;

    Some(ProcessStat {
        state,
        session_id,
        starttime_ticks,
    })
}

/// Read resident pages (2nd field) from `<proc>/<pid>/statm`.
pub fn read_statm_rss_pages(root: &SysRoot, pid: u32) -> io::Result<Option<u64>> {
    let Some(bytes) = read_pid_bytes(root, pid, "statm", false)? else {
        return Ok(None);
    };
    let text = String::from_utf8_lossy(&bytes);
    let rss = text
        .split_ascii_whitespace()
        .nth(1)
        .and_then(|tok| tok.parse::<u64>().ok());
    Ok(rss)
}

/// Read `<proc>/<pid>/status` in a single pass keyed by field name.
pub fn read_status(root: &SysRoot, pid: u32) -> io::Result<Option<ProcessStatus>> {
    let Some(bytes) = read_pid_bytes(root, pid, "status", false)? else {
        return Ok(None);
    };
    let text = String::from_utf8_lossy(&bytes);
    Ok(parse_status_text(&text))
}

/// Parse `/proc/<pid>/status` text by key prefixes instead of line indices.
pub fn parse_status_text(text: &str) -> Option<ProcessStatus> {
    let mut name: Option<String> = None;
    let mut state: Option<char> = None;
    let mut ppid: Option<u32> = None;
    let mut euid: Option<u32> = None;
    let mut egid: Option<u32> = None;
    let mut vm_size_kib: u64 = 0;
    let mut vm_rss_kib: u64 = 0;
    let mut vm_swap_kib: u64 = 0;
    let mut rss_anon_kib: Option<u64> = None;
    let mut rss_file_kib: Option<u64> = None;
    let mut rss_shmem_kib: Option<u64> = None;

    for line in text.lines() {
        let Some((key, rest)) = line.split_once(':') else {
            continue;
        };
        let trimmed = rest.trim();
        match key {
            "Name" => {
                let raw_name = rest.strip_prefix('\t').unwrap_or_else(|| rest.trim_start());
                name = Some(raw_name.to_owned());
            }
            "State" => state = trimmed.chars().next(),
            "PPid" => ppid = trimmed.parse::<u32>().ok(),
            "Uid" => {
                euid = trimmed
                    .split_ascii_whitespace()
                    .nth(1)
                    .and_then(|tok| tok.parse::<u32>().ok());
            }
            "Gid" => {
                egid = trimmed
                    .split_ascii_whitespace()
                    .nth(1)
                    .and_then(|tok| tok.parse::<u32>().ok());
            }
            "VmSize" => vm_size_kib = parse_kib_prefix(trimmed),
            "VmRSS" => vm_rss_kib = parse_kib_prefix(trimmed),
            "VmSwap" => vm_swap_kib = parse_kib_prefix(trimmed),
            "RssAnon" => {
                rss_anon_kib = trimmed
                    .split_ascii_whitespace()
                    .next()
                    .and_then(|tok| tok.parse::<u64>().ok());
            }
            "RssFile" => {
                rss_file_kib = trimmed
                    .split_ascii_whitespace()
                    .next()
                    .and_then(|tok| tok.parse::<u64>().ok());
            }
            "RssShmem" => {
                rss_shmem_kib = trimmed
                    .split_ascii_whitespace()
                    .next()
                    .and_then(|tok| tok.parse::<u64>().ok());
            }
            _ => {}
        }
    }

    Some(ProcessStatus {
        name: name?,
        state: state?,
        ppid: ppid?,
        euid: euid?,
        egid: egid?,
        vm_size_kib,
        vm_rss_kib,
        vm_swap_kib,
        rss_anon_kib,
        rss_file_kib,
        rss_shmem_kib,
    })
}

fn parse_kib_prefix(val: &str) -> u64 {
    val.split_ascii_whitespace()
        .next()
        .and_then(|tok| tok.parse::<u64>().ok())
        .unwrap_or(0)
}

/// Read cgroup v1 (`name=systemd`) and cgroup v2 (`0::`) paths from `<proc>/<pid>/cgroup`.
pub fn read_cgroups(root: &SysRoot, pid: u32) -> io::Result<Option<CgroupInfo>> {
    let Some(bytes) = read_pid_bytes(root, pid, "cgroup", false)? else {
        return Ok(None);
    };
    let text = String::from_utf8_lossy(&bytes);
    Ok(Some(parse_cgroups_text(&text)))
}

/// Extract cgroup v1 (`name=systemd`) and cgroup v2 (`0::`) paths from `/proc/<pid>/cgroup` content.
pub fn parse_cgroups_text(text: &str) -> CgroupInfo {
    let mut info = CgroupInfo::default();
    for line in text.lines() {
        if let Some(path) = line.strip_prefix("0::") {
            info.v2 = path.to_owned();
            continue;
        }
        let mut parts = line.splitn(3, ':');
        let (_id, Some(controllers), Some(path)) = (parts.next(), parts.next(), parts.next())
        else {
            continue;
        };
        if controllers.split(',').any(|ctrl| ctrl == "name=systemd") {
            info.v1 = path.to_owned();
        }
    }
    info
}

/// Read `<proc>/<pid>/cmdline`, replacing NUL bytes with spaces (bounded to 256 KiB).
pub fn read_cmdline(root: &SysRoot, pid: u32) -> io::Result<Option<String>> {
    let Some(bytes) = read_pid_bytes_capped(root, pid, "cmdline", false, MAX_PROC_TEXT_BYTES)?
    else {
        return Ok(None);
    };
    Ok(Some(decode_nul_separated(bytes)))
}

/// Read `<proc>/<pid>/environ` as bounded raw NUL-delimited bytes, returning `Ok(None)` if vanished or unreadable.
pub fn read_environ_raw(root: &SysRoot, pid: u32) -> io::Result<Option<Vec<u8>>> {
    read_pid_bytes_capped(root, pid, "environ", true, MAX_PROC_TEXT_BYTES)
}

/// Read `<proc>/<pid>/environ`, returning `Ok(None)` if vanished or unreadable.
pub fn read_environ(root: &SysRoot, pid: u32) -> io::Result<Option<String>> {
    let Some(bytes) = read_environ_raw(root, pid)? else {
        return Ok(None);
    };
    Ok(Some(decode_nul_separated(bytes)))
}

fn decode_nul_separated(mut bytes: Vec<u8>) -> String {
    for byte in &mut bytes {
        if *byte == 0 {
            *byte = b' ';
        }
    }
    while bytes.last().is_some_and(u8::is_ascii_whitespace) {
        bytes.pop();
    }
    match String::from_utf8(bytes) {
        Ok(text) => text,
        Err(err) => String::from_utf8_lossy(err.as_bytes()).into_owned(),
    }
}

/// Read target of `<proc>/<pid>/exe` without resolving through mounted paths.
pub fn read_exe_realpath(root: &SysRoot, pid: u32) -> io::Result<Option<String>> {
    read_proc_link(&root.pid_file(pid, "exe"))
}

/// Read target of `<proc>/<pid>/cwd` without resolving through mounted paths.
pub fn read_cwd_realpath(root: &SysRoot, pid: u32) -> io::Result<Option<String>> {
    read_proc_link(&root.pid_file(pid, "cwd"))
}

fn read_proc_link(path: &Path) -> io::Result<Option<String>> {
    match fs::read_link(path) {
        Ok(target) => Ok(Some(target.to_string_lossy().into_owned())),
        Err(err) if is_vanished_or_denied(&err, true) => Ok(None),
        Err(err) => Err(err),
    }
}

/// Read system uptime in seconds from `<proc>/uptime`.
pub fn read_uptime_secs(root: &SysRoot) -> io::Result<f64> {
    let text = fs::read_to_string(root.proc_path("uptime"))?;
    let token = text
        .split_ascii_whitespace()
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "empty /proc/uptime"))?;
    token
        .parse::<f64>()
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid /proc/uptime float"))
}

/// Compute process lifetime in seconds using system uptime and `starttime_ticks`.
pub fn process_lifetime_secs(uptime_secs: f64, starttime_ticks: u64) -> f64 {
    let start_secs = (starttime_ticks as f64) / (clock_ticks_per_sec() as f64);
    (uptime_secs - start_secs).max(0.0)
}

/// Walk parent PIDs up to `max_depth`, stopping after PID 1 or on missing/cyclic parents.
pub fn read_ancestry(root: &SysRoot, pid: u32, max_depth: usize) -> Vec<(u32, String)> {
    let mut ancestry = Vec::with_capacity(max_depth.min(32));
    let mut current = pid;

    for _ in 0..max_depth {
        let Ok(Some(status)) = read_status(root, current) else {
            break;
        };
        let ppid = status.ppid;
        if ppid == 0
            || ppid == current
            || ppid == pid
            || ancestry.iter().any(|(seen, _)| *seen == ppid)
        {
            break;
        }
        let pname = read_comm(root, ppid).ok().flatten().unwrap_or_default();
        ancestry.push((ppid, pname));
        if ppid == 1 {
            break;
        }
        current = ppid;
    }

    ancestry
}

fn read_pid_i32(root: &SysRoot, pid: u32, file: &str) -> io::Result<Option<i32>> {
    let Some(bytes) = read_pid_bytes(root, pid, file, false)? else {
        return Ok(None);
    };
    let text = String::from_utf8_lossy(&bytes);
    match text.trim().parse::<i32>() {
        Ok(value) => Ok(Some(value)),
        Err(_) => Ok(None),
    }
}

fn read_pid_bytes(
    root: &SysRoot,
    pid: u32,
    file: &str,
    allow_permission_denied: bool,
) -> io::Result<Option<Vec<u8>>> {
    read_pid_bytes_capped(
        root,
        pid,
        file,
        allow_permission_denied,
        MAX_PROC_META_BYTES,
    )
}

fn read_pid_bytes_capped(
    root: &SysRoot,
    pid: u32,
    file: &str,
    allow_permission_denied: bool,
    max_bytes: usize,
) -> io::Result<Option<Vec<u8>>> {
    let handle = match File::open(root.pid_file(pid, file)) {
        Ok(f) => f,
        Err(err) if is_vanished_or_denied(&err, allow_permission_denied) => return Ok(None),
        Err(err) => return Err(err),
    };
    let mut bytes = Vec::with_capacity(max_bytes.min(4096));
    let mut limited = handle.take(max_bytes as u64);
    match limited.read_to_end(&mut bytes) {
        Ok(_) => Ok(Some(bytes)),
        Err(err) if is_vanished_or_denied(&err, allow_permission_denied) => Ok(None),
        Err(err) => Err(err),
    }
}

fn is_vanished_or_denied(err: &io::Error, allow_permission_denied: bool) -> bool {
    if matches!(
        err.kind(),
        io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
    ) {
        return true;
    }
    if allow_permission_denied && err.kind() == io::ErrorKind::PermissionDenied {
        return true;
    }
    err.raw_os_error() == Some(libc::ESRCH)
}
