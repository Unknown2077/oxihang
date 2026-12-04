use std::collections::BTreeMap;
use std::io::{self, Write};
use std::time::Duration;

/// Plain-text logger writing standard diagnostics to stdout and errors to stderr.
#[derive(Debug, Default, Clone, Copy)]
pub struct Logger;

impl Logger {
    /// Create a new logger instance.
    pub fn new() -> Self {
        Self
    }

    /// Print an informational message line to stdout (ignoring broken pipes).
    pub fn log(&self, message: &str) {
        let mut stdout = io::stdout().lock();
        let _ = writeln!(stdout, "{message}");
    }

    /// Print a warning line to stderr (ignoring broken pipes).
    pub fn warn(&self, message: &str) {
        let mut stderr = io::stderr().lock();
        let _ = writeln!(stderr, "WARNING: {message}");
        let _ = stderr.flush();
    }

    /// Print an error line to stderr immediately.
    pub fn error(&self, message: &str) {
        let mut stderr = io::stderr().lock();
        let _ = writeln!(stderr, "ERROR: {message}");
        let _ = stderr.flush();
    }

    /// Flush buffered stdout output.
    pub fn flush(&self) {
        let _ = io::stdout().flush();
    }
}

/// Counts corrective actions and notable events over the daemon lifetime.
#[derive(Debug, Default, Clone)]
pub struct ActionStats {
    counts: BTreeMap<String, u64>,
}

impl ActionStats {
    /// Create an empty statistics tracker.
    pub fn new() -> Self {
        Self {
            counts: BTreeMap::new(),
        }
    }

    /// Increment the counter for an event label.
    pub fn record(&mut self, key: impl Into<String>) {
        let entry = self.counts.entry(key.into()).or_insert(0);
        *entry += 1;
    }

    /// Read the count for a specific key, if recorded.
    pub fn get(&self, key: &str) -> u64 {
        self.counts.get(key).copied().unwrap_or(0)
    }

    /// Format the action summary for logging.
    pub fn format_summary(&self, uptime: Duration) -> String {
        let elapsed_str = format_duration(uptime.as_secs_f64());
        if self.counts.is_empty() {
            return format!("No corrective actions applied in the last {elapsed_str}");
        }

        let mut output = format!("What happened in the last {elapsed_str}:");
        for (event, count) in &self.counts {
            output.push_str(&format!("\n  {event}: {count}"));
        }
        output
    }
}

/// Replace control characters and ANSI escape sequences so untrusted procfs text stays single-line.
pub fn sanitize_terminal_text(input: &str) -> String {
    if !input.chars().any(char::is_control) {
        return input.to_owned();
    }
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '\n' | '\r' | '\t' => out.push(' '),
            c if c.is_control() => out.push('?'),
            c => out.push(c),
        }
    }
    out
}

/// Format a non-negative duration in seconds into a human-readable string.
pub fn format_duration(seconds: f64) -> String {
    let clamped = if seconds.is_finite() && seconds > 0.0 {
        seconds
    } else {
        0.0
    };

    if clamped < 59.95 {
        return format!("{clamped:.1}s");
    }

    let total_secs = clamped.round() as u64;
    let total_mins = total_secs / 60;
    let rem_secs = total_secs % 60;
    if total_secs < 3600 {
        return format!("{total_mins}min {rem_secs}s");
    }

    let total_hours = total_mins / 60;
    let rem_mins = total_mins % 60;
    if total_secs < 86_400 {
        return format!("{total_hours}h {rem_mins}min {rem_secs}s");
    }

    let days = total_hours / 24;
    let rem_hours = total_hours % 24;
    format!("{days}d {rem_hours}h {rem_mins}min {rem_secs}s")
}
