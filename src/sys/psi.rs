use std::fmt;
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::PathBuf;

use thiserror::Error;

/// Selectable Linux Pressure Stall Information (PSI) metric.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PsiMetric {
    SomeAvg10,
    SomeAvg60,
    SomeAvg300,
    FullAvg10,
    FullAvg60,
    FullAvg300,
}

impl PsiMetric {
    /// Parse a metric string matching `nohang.conf` values.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "some_avg10" => Some(Self::SomeAvg10),
            "some_avg60" => Some(Self::SomeAvg60),
            "some_avg300" => Some(Self::SomeAvg300),
            "full_avg10" => Some(Self::FullAvg10),
            "full_avg60" => Some(Self::FullAvg60),
            "full_avg300" => Some(Self::FullAvg300),
            _ => None,
        }
    }

    /// Return the `nohang.conf` canonical name.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::SomeAvg10 => "some_avg10",
            Self::SomeAvg60 => "some_avg60",
            Self::SomeAvg300 => "some_avg300",
            Self::FullAvg10 => "full_avg10",
            Self::FullAvg60 => "full_avg60",
            Self::FullAvg300 => "full_avg300",
        }
    }
}

impl fmt::Display for PsiMetric {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Parsed values from `/proc/pressure/memory` (or cgroup `memory.pressure`).
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct PsiSnapshot {
    pub some_avg10: f64,
    pub some_avg60: f64,
    pub some_avg300: f64,
    pub full_avg10: f64,
    pub full_avg60: f64,
    pub full_avg300: f64,
}

impl PsiSnapshot {
    /// Extract the configured metric value.
    pub fn value(self, metric: PsiMetric) -> f64 {
        match metric {
            PsiMetric::SomeAvg10 => self.some_avg10,
            PsiMetric::SomeAvg60 => self.some_avg60,
            PsiMetric::SomeAvg300 => self.some_avg300,
            PsiMetric::FullAvg10 => self.full_avg10,
            PsiMetric::FullAvg60 => self.full_avg60,
            PsiMetric::FullAvg300 => self.full_avg300,
        }
    }
}

/// Errors reading or parsing a Linux PSI file.
#[derive(Debug, Error)]
pub enum PsiError {
    #[error("I/O error reading PSI file: {0}")]
    Io(#[from] io::Error),
    #[error("invalid PSI file format")]
    InvalidFormat,
}

/// Persistent PSI reader using a fixed stack buffer for zero allocations on read.
pub struct PsiReader {
    path: PathBuf,
    file: Option<File>,
    buf: [u8; 512],
}

impl PsiReader {
    /// Create a reader targeting `path` and attempt an initial open.
    pub fn new(path: impl Into<PathBuf>) -> Self {
        let path = path.into();
        let file = File::open(&path).ok();
        Self {
            path,
            file,
            buf: [0u8; 512],
        }
    }

    /// Read and parse current PSI metrics, retrying on `EINTR` and reopening stale handles.
    pub fn read(&mut self) -> Result<PsiSnapshot, PsiError> {
        for attempt in 0..2 {
            let handle = match self.file.as_mut() {
                Some(existing) => existing,
                None => self.file.insert(File::open(&self.path)?),
            };

            match read_psi_bytes(handle, &mut self.buf) {
                Ok(total_read) => {
                    let text = std::str::from_utf8(&self.buf[..total_read])
                        .map_err(|_| PsiError::InvalidFormat)?;
                    return parse_psi_str(text);
                }
                Err(err) if attempt == 0 => {
                    let _ = err;
                    self.file = None;
                }
                Err(err) => return Err(PsiError::Io(err)),
            }
        }
        Err(PsiError::InvalidFormat)
    }
}

fn read_psi_bytes(handle: &mut File, buf: &mut [u8; 512]) -> io::Result<usize> {
    loop {
        match handle.seek(SeekFrom::Start(0)) {
            Ok(_) => break,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        }
    }

    let mut total_read = 0usize;
    while total_read < buf.len() {
        match handle.read(&mut buf[total_read..]) {
            Ok(0) => break,
            Ok(bytes_read) => total_read += bytes_read,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        }
    }
    Ok(total_read)
}

/// Parse PSI file content (`some ...` and `full ...` lines).
pub fn parse_psi_str(text: &str) -> Result<PsiSnapshot, PsiError> {
    let mut some: Option<(f64, f64, f64)> = None;
    let mut full: Option<(f64, f64, f64)> = None;

    for line in text.lines() {
        let mut tokens = line.split_ascii_whitespace();
        let Some(kind) = tokens.next() else {
            continue;
        };
        if kind == "some" {
            some = Some(parse_psi_line_averages(tokens)?);
        } else if kind == "full" {
            full = Some(parse_psi_line_averages(tokens)?);
        }
    }

    let (some_avg10, some_avg60, some_avg300) = some.ok_or(PsiError::InvalidFormat)?;
    let (full_avg10, full_avg60, full_avg300) = full.ok_or(PsiError::InvalidFormat)?;

    Ok(PsiSnapshot {
        some_avg10,
        some_avg60,
        some_avg300,
        full_avg10,
        full_avg60,
        full_avg300,
    })
}

fn parse_psi_line_averages<'a, I>(tokens: I) -> Result<(f64, f64, f64), PsiError>
where
    I: Iterator<Item = &'a str>,
{
    let mut avg10: Option<f64> = None;
    let mut avg60: Option<f64> = None;
    let mut avg300: Option<f64> = None;

    for token in tokens {
        if let Some(val) = token.strip_prefix("avg10=") {
            avg10 = parse_finite_psi(val);
        } else if let Some(val) = token.strip_prefix("avg60=") {
            avg60 = parse_finite_psi(val);
        } else if let Some(val) = token.strip_prefix("avg300=") {
            avg300 = parse_finite_psi(val);
        }
    }

    match (avg10, avg60, avg300) {
        (Some(a10), Some(a60), Some(a300)) => Ok((a10, a60, a300)),
        _ => Err(PsiError::InvalidFormat),
    }
}

fn parse_finite_psi(raw: &str) -> Option<f64> {
    raw.parse::<f64>()
        .ok()
        .filter(|val| val.is_finite() && *val >= 0.0)
}
