use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::PathBuf;

use thiserror::Error;

use crate::sys::root::SysRoot;

/// Convert KiB to the nearest MiB.
pub fn kib_to_mib(kib: u64) -> u64 {
    (kib / 1024) + u64::from(kib % 1024 >= 512)
}

/// Compute `(part / total) * 100.0`, returning `0.0` when `total == 0`.
pub fn pct_of(part: u64, total: u64) -> f64 {
    if total == 0 {
        0.0
    } else {
        (part as f64 / total as f64) * 100.0
    }
}

/// Point-in-time snapshot of system memory and swap in KiB.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MemorySnapshot {
    pub mem_total_kib: u64,
    pub mem_free_kib: u64,
    pub mem_available_kib: u64,
    pub buffers_kib: u64,
    pub cached_kib: u64,
    pub sreclaimable_kib: u64,
    pub shmem_kib: u64,
    pub swap_total_kib: u64,
    pub swap_free_kib: u64,
    pub zfs_arc_reclaimable_kib: u64,
}

impl MemorySnapshot {
    /// Approximate non-cache RAM used in KiB.
    pub fn mem_used_kib(&self) -> u64 {
        let non_used = self
            .mem_free_kib
            .saturating_add(self.buffers_kib)
            .saturating_add(self.cached_kib)
            .saturating_add(self.sreclaimable_kib);
        self.mem_total_kib.saturating_sub(non_used)
    }

    /// Page cache plus reclaimable slab memory in KiB.
    pub fn cache_kib(&self) -> u64 {
        self.cached_kib.saturating_add(self.sreclaimable_kib)
    }

    /// Swap currently in use in KiB.
    pub fn swap_used_kib(&self) -> u64 {
        self.swap_total_kib.saturating_sub(self.swap_free_kib)
    }

    /// Available memory including reclaimable ZFS ARC in KiB, clamped to `mem_total_kib`.
    pub fn effective_available_kib(&self) -> u64 {
        self.mem_available_kib
            .saturating_add(self.zfs_arc_reclaimable_kib)
            .min(self.mem_total_kib)
    }
}

/// Errors reading or parsing `/proc/meminfo`.
#[derive(Debug, Error)]
pub enum MemInfoError {
    #[error("I/O error reading memory info: {0}")]
    Io(#[from] io::Error),
    #[error("invalid UTF-8 in /proc/meminfo")]
    InvalidUtf8,
    #[error("missing required field '{0}' in /proc/meminfo (Linux 3.14+ required)")]
    MissingField(&'static str),
    #[error("invalid numeric value for '{0}' in /proc/meminfo")]
    InvalidValue(&'static str),
}

/// Persistent `/proc/meminfo` reader using a preallocated scratch buffer.
pub struct MemInfoReader {
    file: File,
    buf: Vec<u8>,
    zfs_arcstats_path: PathBuf,
    zfs_detected: bool,
    zfs_buf: Vec<u8>,
}

impl MemInfoReader {
    /// Open `/proc/meminfo` under `root` and probe optional ZFS ARC statistics.
    pub fn new(root: &SysRoot) -> Result<Self, MemInfoError> {
        let file = File::open(root.proc_path("meminfo"))?;
        let zfs_arcstats_path = root.proc_path("spl/kstat/zfs/arcstats");
        let zfs_detected = zfs_arcstats_path.exists();
        let zfs_buf = if zfs_detected {
            Vec::with_capacity(8192)
        } else {
            Vec::new()
        };

        Ok(Self {
            file,
            buf: Vec::with_capacity(8192),
            zfs_arcstats_path,
            zfs_detected,
            zfs_buf,
        })
    }

    /// Whether ZFS ARC statistics have been observed.
    pub fn has_zfs(&self) -> bool {
        self.zfs_detected
    }

    /// Seek to start and parse a fresh `MemorySnapshot` without steady-state allocations.
    pub fn read(&mut self) -> Result<MemorySnapshot, MemInfoError> {
        self.file.seek(SeekFrom::Start(0))?;
        self.buf.clear();
        self.file.read_to_end(&mut self.buf)?;

        let text = std::str::from_utf8(&self.buf).map_err(|_| MemInfoError::InvalidUtf8)?;
        let mut snapshot = parse_meminfo_str(text)?;

        if self.zfs_detected
            && let Some(reclaimable) =
                read_zfs_arc_reclaimable_kib(&self.zfs_arcstats_path, &mut self.zfs_buf)
        {
            snapshot.zfs_arc_reclaimable_kib = reclaimable;
        }

        Ok(snapshot)
    }
}

fn parse_meminfo_str(text: &str) -> Result<MemorySnapshot, MemInfoError> {
    let mut mem_total: Option<u64> = None;
    let mut mem_available: Option<u64> = None;
    let mut snapshot = MemorySnapshot::default();

    for line in text.lines() {
        let Some((key, rest)) = line.split_once(':') else {
            continue;
        };
        let value = parse_kib_field(rest);
        match key {
            "MemTotal" => {
                let parsed = value.ok_or(MemInfoError::InvalidValue("MemTotal"))?;
                mem_total = Some(parsed);
                snapshot.mem_total_kib = parsed;
            }
            "MemAvailable" => {
                let parsed = value.ok_or(MemInfoError::InvalidValue("MemAvailable"))?;
                mem_available = Some(parsed);
                snapshot.mem_available_kib = parsed;
            }
            "MemFree" => {
                snapshot.mem_free_kib = value.ok_or(MemInfoError::InvalidValue("MemFree"))?;
            }
            "Buffers" => {
                snapshot.buffers_kib = value.ok_or(MemInfoError::InvalidValue("Buffers"))?;
            }
            "Cached" => {
                snapshot.cached_kib = value.ok_or(MemInfoError::InvalidValue("Cached"))?;
            }
            "SReclaimable" => {
                snapshot.sreclaimable_kib =
                    value.ok_or(MemInfoError::InvalidValue("SReclaimable"))?;
            }
            "Shmem" => {
                snapshot.shmem_kib = value.ok_or(MemInfoError::InvalidValue("Shmem"))?;
            }
            "SwapTotal" => {
                snapshot.swap_total_kib = value.ok_or(MemInfoError::InvalidValue("SwapTotal"))?;
            }
            "SwapFree" => {
                snapshot.swap_free_kib = value.ok_or(MemInfoError::InvalidValue("SwapFree"))?;
            }
            _ => {}
        }
    }

    let _ = mem_total.ok_or(MemInfoError::MissingField("MemTotal"))?;
    let _ = mem_available.ok_or(MemInfoError::MissingField("MemAvailable"))?;

    Ok(snapshot)
}

fn parse_kib_field(rest: &str) -> Option<u64> {
    rest.split_ascii_whitespace().next()?.parse::<u64>().ok()
}

fn read_zfs_arc_reclaimable_kib(path: &PathBuf, buf: &mut Vec<u8>) -> Option<u64> {
    let mut file = File::open(path).ok()?;
    buf.clear();
    file.read_to_end(buf).ok()?;
    let text = String::from_utf8_lossy(buf);
    Some(parse_zfs_arcstats_kib(&text))
}

fn parse_zfs_arcstats_kib(text: &str) -> u64 {
    let mut in_body = false;
    let mut size: Option<u64> = None;
    let mut c_min: Option<u64> = None;

    for line in text.lines() {
        if !in_body {
            if line.contains("name") && line.contains("data") {
                in_body = true;
            }
            continue;
        }
        let mut parts = line.split_ascii_whitespace();
        let (Some(name), Some(_data_type), Some(raw_val)) =
            (parts.next(), parts.next(), parts.next())
        else {
            continue;
        };
        let Ok(val) = raw_val.parse::<u64>() else {
            continue;
        };
        match name {
            "size" => size = Some(val),
            "c_min" => c_min = Some(val),
            _ => {}
        }
    }

    // OpenZFS `size` already includes `arc_meta_used`; reclaimable ARC is `max(size - c_min, 0)`.
    match (size, c_min) {
        (Some(sz), Some(min)) => sz.saturating_sub(min) / 1024,
        _ => 0,
    }
}
