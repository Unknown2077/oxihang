use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use thiserror::Error;

use crate::action::try_acquire_slot;
use crate::logging::Logger;
use crate::sys::os::spawn_signal_masked_thread;

const MAX_COMMAND_WORKERS: usize = 16;
const WAIT_POLL_INTERVAL: Duration = Duration::from_millis(25);
const CMD_THREAD_STACK_BYTES: usize = 256 * 1024;

/// Errors parsing or executing external action commands.
#[derive(Debug, Error)]
pub enum ExecError {
    #[error("command string is empty")]
    EmptyCommand,
    #[error("command executable is empty")]
    EmptyExecutable,
    #[error("command template uses $SERVICE but victim has no .service cgroup")]
    MissingService,
    #[error("unclosed quote in command string")]
    UnclosedQuote,
    #[error("trailing backslash escape in command string")]
    TrailingEscape,
    #[error("active command worker limit ({0}) reached")]
    WorkerLimitReached(usize),
    #[error("I/O error running command: {0}")]
    Io(#[from] std::io::Error),
}

/// Outcome of running a bounded-timeout command synchronously.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommandOutcome {
    Exited(Option<i32>),
    TimedOut,
}

/// Static inspection of a parsed command template for startup/`--check` diagnostics.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandInspection {
    /// Literal `argv[0]` when it contains no expanded placeholders (`None` if dynamic).
    pub literal_program: Option<String>,
    /// Unexpanded `$VAR` / `${VAR}` tokens (outside single quotes) passed literally at runtime.
    pub unexpanded_vars: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum QuoteState {
    None,
    Single,
    Double,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TemplatePart {
    Char(char),
    Pid,
    Name,
    Service,
}

fn match_template_var(rest: &str) -> Option<(TemplatePart, usize)> {
    for (name, part) in [
        ("SERVICE", TemplatePart::Service),
        ("NAME", TemplatePart::Name),
        ("PID", TemplatePart::Pid),
    ] {
        if let Some(after) = rest.strip_prefix(name)
            && after
                .chars()
                .next()
                .is_none_or(|ch| !ch.is_ascii_alphanumeric() && ch != '_')
        {
            return Some((part, name.len()));
        }
    }
    None
}

fn is_shell_ident(ident: &str) -> bool {
    let mut chars = ident.chars();
    chars
        .next()
        .is_some_and(|ch| ch.is_ascii_alphabetic() || ch == '_')
        && chars.all(|ch| ch.is_ascii_alphanumeric() || ch == '_')
}

fn match_unexpanded_var(rest: &str) -> Option<String> {
    if let Some(braced) = rest.strip_prefix('{') {
        let (ident, _) = braced.split_once('}')?;
        if is_shell_ident(ident) {
            return Some(format!("${{{ident}}}"));
        }
        return None;
    }

    let len = rest
        .char_indices()
        .take_while(|&(idx, ch)| {
            if idx == 0 {
                ch.is_ascii_alphabetic() || ch == '_'
            } else {
                ch.is_ascii_alphanumeric() || ch == '_'
            }
        })
        .map(|(idx, ch)| idx + ch.len_utf8())
        .last()?;
    Some(format!("${}", &rest[..len]))
}

fn record_unexpanded_var(rest: &str, unexpanded_vars: &mut Vec<String>) {
    if let Some(var) = match_unexpanded_var(rest)
        && !unexpanded_vars.contains(&var)
    {
        unexpanded_vars.push(var);
    }
}

fn parse_command_parts(
    input: &str,
    expand_vars: bool,
) -> Result<Vec<Vec<TemplatePart>>, ExecError> {
    Ok(parse_command_parts_with_vars(input, expand_vars)?.0)
}

fn parse_command_parts_with_vars(
    input: &str,
    expand_vars: bool,
) -> Result<(Vec<Vec<TemplatePart>>, Vec<String>), ExecError> {
    let mut tokens: Vec<Vec<TemplatePart>> = Vec::new();
    let mut unexpanded_vars: Vec<String> = Vec::new();
    let mut current: Vec<TemplatePart> = Vec::new();
    let mut in_token = false;
    let mut quote = QuoteState::None;
    let mut idx = 0usize;

    while idx < input.len() {
        let ch = input[idx..]
            .chars()
            .next()
            .expect("idx is on char boundary");
        let ch_len = ch.len_utf8();

        match quote {
            QuoteState::None => {
                if ch.is_whitespace() {
                    if in_token {
                        tokens.push(std::mem::take(&mut current));
                        in_token = false;
                    }
                    idx += ch_len;
                } else if ch == '\'' {
                    quote = QuoteState::Single;
                    in_token = true;
                    idx += ch_len;
                } else if ch == '"' {
                    quote = QuoteState::Double;
                    in_token = true;
                    idx += ch_len;
                } else if ch == '\\' {
                    let after = idx + ch_len;
                    let escaped = input[after..]
                        .chars()
                        .next()
                        .ok_or(ExecError::TrailingEscape)?;
                    current.push(TemplatePart::Char(escaped));
                    in_token = true;
                    idx = after + escaped.len_utf8();
                } else if expand_vars
                    && ch == '$'
                    && let Some((var, var_len)) = match_template_var(&input[idx + 1..])
                {
                    current.push(var);
                    in_token = true;
                    idx += 1 + var_len;
                } else {
                    if ch == '$' {
                        record_unexpanded_var(&input[idx + 1..], &mut unexpanded_vars);
                    }
                    current.push(TemplatePart::Char(ch));
                    in_token = true;
                    idx += ch_len;
                }
            }
            QuoteState::Single => {
                if ch == '\'' {
                    quote = QuoteState::None;
                } else {
                    current.push(TemplatePart::Char(ch));
                }
                idx += ch_len;
            }
            QuoteState::Double => {
                if ch == '"' {
                    quote = QuoteState::None;
                    idx += ch_len;
                } else if ch == '\\' {
                    let after = idx + ch_len;
                    let Some(next) = input[after..].chars().next() else {
                        return Err(ExecError::TrailingEscape);
                    };
                    if matches!(next, '\\' | '"' | '$') {
                        current.push(TemplatePart::Char(next));
                        idx = after + next.len_utf8();
                    } else {
                        current.push(TemplatePart::Char('\\'));
                        idx = after;
                    }
                } else if expand_vars
                    && ch == '$'
                    && let Some((var, var_len)) = match_template_var(&input[idx + 1..])
                {
                    current.push(var);
                    idx += 1 + var_len;
                } else {
                    if ch == '$' {
                        record_unexpanded_var(&input[idx + 1..], &mut unexpanded_vars);
                    }
                    current.push(TemplatePart::Char(ch));
                    idx += ch_len;
                }
            }
        }
    }

    if quote != QuoteState::None {
        return Err(ExecError::UnclosedQuote);
    }
    if in_token {
        tokens.push(current);
    }
    if tokens.is_empty() {
        return Err(ExecError::EmptyCommand);
    }
    if tokens[0].is_empty() {
        return Err(ExecError::EmptyExecutable);
    }

    Ok((tokens, unexpanded_vars))
}

/// Inspect a command template for literal `argv[0]` resolution and unexpanded `$VAR` references.
pub fn inspect_command_template(
    template: &str,
    supports_placeholders: bool,
) -> Result<CommandInspection, ExecError> {
    let (tokens, unexpanded_vars) = parse_command_parts_with_vars(template, supports_placeholders)?;
    let literal_program = tokens[0]
        .iter()
        .map(|part| match part {
            TemplatePart::Char(ch) => Some(*ch),
            TemplatePart::Pid | TemplatePart::Name | TemplatePart::Service => None,
        })
        .collect::<Option<String>>();

    Ok(CommandInspection {
        literal_program,
        unexpanded_vars,
    })
}

/// Split a shell-like command line into `argv` tokens without invoking `/bin/sh`.
pub fn split_command_args(input: &str) -> Result<Vec<String>, ExecError> {
    let part_tokens = parse_command_parts(input, false)?;
    Ok(part_tokens
        .into_iter()
        .map(|parts| {
            parts
                .into_iter()
                .filter_map(|part| match part {
                    TemplatePart::Char(ch) => Some(ch),
                    TemplatePart::Pid | TemplatePart::Name | TemplatePart::Service => None,
                })
                .collect()
        })
        .collect())
}

/// Split `template` into tokens first, then safely expand `$PID`, `$NAME`, and `$SERVICE` in one pass.
pub fn expand_template_args(
    template: &str,
    pid: u32,
    name: &str,
    service: &str,
) -> Result<Vec<String>, ExecError> {
    let part_tokens = parse_command_parts(template, true)?;
    let pid_str = pid.to_string();
    let mut args = Vec::with_capacity(part_tokens.len());

    for parts in part_tokens {
        let mut rendered = String::new();
        for part in parts {
            match part {
                TemplatePart::Char(ch) => rendered.push(ch),
                TemplatePart::Pid => rendered.push_str(&pid_str),
                TemplatePart::Name => rendered.push_str(name),
                TemplatePart::Service => {
                    if service.is_empty() {
                        return Err(ExecError::MissingService);
                    }
                    rendered.push_str(service);
                }
            }
        }
        args.push(rendered);
    }

    if args.is_empty() {
        return Err(ExecError::EmptyCommand);
    }
    if args[0].is_empty() {
        return Err(ExecError::EmptyExecutable);
    }
    Ok(args)
}

/// Extract a `<unit>.service` segment from cgroup v1 (preferring deepest) or v2 paths, if present.
pub fn extract_service_name<'a>(cgroup_v1: &'a str, cgroup_v2: &'a str) -> &'a str {
    find_service_segment(cgroup_v1)
        .or_else(|| find_service_segment(cgroup_v2))
        .unwrap_or("")
}

fn find_service_segment(cgroup_path: &str) -> Option<&str> {
    cgroup_path
        .rsplit('/')
        .find(|seg| seg.len() > ".service".len() && seg.ends_with(".service"))
}

/// Run `argv` directly without a shell and terminate its process group with `SIGKILL` on timeout.
pub fn run_command_with_timeout(
    argv: &[String],
    timeout: Duration,
) -> Result<CommandOutcome, ExecError> {
    let Some((program, args)) = argv.split_first() else {
        return Err(ExecError::EmptyCommand);
    };
    if program.is_empty() {
        return Err(ExecError::EmptyExecutable);
    }

    let mut cmd = Command::new(program);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .process_group(0);

    // SAFETY: Runs post-fork before exec using only async-signal-safe raw syscalls.
    unsafe {
        cmd.pre_exec(|| {
            let mut empty_set: libc::sigset_t = std::mem::zeroed();
            libc::sigemptyset(&mut empty_set);
            libc::sigprocmask(libc::SIG_SETMASK, &empty_set, std::ptr::null_mut());

            let fd = libc::open(
                c"/proc/self/oom_score_adj".as_ptr(),
                libc::O_WRONLY | libc::O_CLOEXEC,
            );
            if fd >= 0 {
                let payload = b"0\n";
                let _ = libc::write(fd, payload.as_ptr().cast::<libc::c_void>(), payload.len());
                libc::close(fd);
            }
            Ok(())
        });
    }

    let mut child = cmd.spawn()?;

    let start = Instant::now();
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(CommandOutcome::Exited(status.code()));
        }
        if start.elapsed() >= timeout {
            if let Ok(pgid) = i32::try_from(child.id())
                && pgid > 0
            {
                // SAFETY: `-pgid` signals only the dedicated process group created via `process_group(0)`.
                unsafe {
                    libc::kill(-pgid, libc::SIGKILL);
                }
            }
            let _ = child.kill();
            let _ = child.wait();
            return Ok(CommandOutcome::TimedOut);
        }
        thread::sleep(WAIT_POLL_INTERVAL);
    }
}

/// Bounded-concurrency background runner for external action and warning commands.
#[derive(Debug, Default, Clone)]
pub struct CommandRunner {
    active_workers: Arc<AtomicUsize>,
    next_cmd_id: Arc<AtomicU64>,
}

impl CommandRunner {
    /// Create a new bounded command runner.
    pub fn new() -> Self {
        Self::default()
    }

    /// Spawn a background worker running `argv` with an upper execution timeout.
    pub fn spawn_command(
        &self,
        argv: Vec<String>,
        timeout: Duration,
        logger: Logger,
    ) -> Result<u64, ExecError> {
        if argv.is_empty() {
            return Err(ExecError::EmptyCommand);
        }
        if argv[0].is_empty() {
            return Err(ExecError::EmptyExecutable);
        }

        let Some(guard) = try_acquire_slot(&self.active_workers, MAX_COMMAND_WORKERS) else {
            return Err(ExecError::WorkerLimitReached(MAX_COMMAND_WORKERS));
        };
        let cmd_id = self.next_cmd_id.fetch_add(1, Ordering::Relaxed) + 1;
        let thread_name = format!("cmd-{cmd_id}");

        logger.log(&format!(
            "Executing Command-{cmd_id} {argv:?} with timeout {:.1}s",
            timeout.as_secs_f64()
        ));

        spawn_signal_masked_thread(thread_name, CMD_THREAD_STACK_BYTES, move || {
            let _slot = guard;
            let started = Instant::now();
            match run_command_with_timeout(&argv, timeout) {
                Ok(CommandOutcome::Exited(code)) => {
                    logger.log(&format!(
                        "Command-{cmd_id} completed in {:.3}s; exit status: {code:?}",
                        started.elapsed().as_secs_f64()
                    ));
                }
                Ok(CommandOutcome::TimedOut) => {
                    logger.warn(&format!("Timeout expired for Command-{cmd_id}"));
                }
                Err(err) => {
                    logger.warn(&format!("Command-{cmd_id} failed: {err}"));
                }
            }
        })
        .map_err(ExecError::Io)?;

        Ok(cmd_id)
    }
}
