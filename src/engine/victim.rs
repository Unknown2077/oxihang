use std::collections::HashMap;
use std::io;
use std::time::{Duration, Instant};

use crate::action::exec::{CommandRunner, expand_template_args, extract_service_name};
use crate::action::notify::{
    Notifier, format_custom_action_notification, format_signal_notification,
};
use crate::config::{Config, SoftActionField, SoftActionRule};
use crate::engine::monitor::{Evaluation, MonitorState, TriggerLevel, should_sample_psi};
use crate::engine::scorer::{ScoredProcess, score_process};
use crate::engine::table::{format_tasks_table, format_top_badness};
use crate::logging::{ActionStats, Logger, format_duration, sanitize_terminal_text};
use crate::sys::kmsg::KmsgState;
use crate::sys::meminfo::{MemInfoReader, MemorySnapshot, kib_to_mib};
use crate::sys::os::{
    Signal, SignalError, interruptible_sleep, received_signal, send_signal_verified,
};
use crate::sys::proc::{
    CgroupInfo, ProcessId, list_pids, process_lifetime_secs, read_ancestry, read_cgroups,
    read_cmdline, read_comm, read_cwd_realpath, read_exe_realpath, read_oom_score,
    read_oom_score_adj, read_stat, read_statm_rss_pages, read_status, read_uptime_secs,
};
use crate::sys::psi::PsiReader;
use crate::sys::root::SysRoot;
use crate::sys::zram::read_zram_used_kib;

const SEPARATOR_IN: &str = ">>=== STARTING corrective_action() ====>>";
const SEPARATOR_OUT: &str = "<<=== FINISHING corrective_action() ===<<";
const TOP_BADNESS_LIMIT: usize = 15;
const EXIT_POLL_INTERVAL: Duration = Duration::from_millis(10);
const POST_OOM_DELAY_SECS: f64 = 1.0;

/// Previously signaled process entry retained for Soft -> Hard escalation.
#[derive(Debug, Clone)]
pub struct CachedVictim {
    pub name: String,
    pub first_action_at: Instant,
}

/// Tracks processes that received a soft corrective signal.
#[derive(Debug, Default)]
pub struct VictimCache {
    entries: HashMap<ProcessId, CachedVictim>,
}

impl VictimCache {
    /// Create an empty victim cache.
    pub fn new() -> Self {
        Self {
            entries: HashMap::new(),
        }
    }

    /// Number of tracked victims.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether the cache has no tracked victims.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Inspect an entry by `ProcessId`.
    pub fn get(&self, id: &ProcessId) -> Option<&CachedVictim> {
        self.entries.get(id)
    }

    /// Record a soft action timestamp if not already cached.
    pub fn record_soft(&mut self, id: ProcessId, name: String, now: Instant) {
        self.entries.entry(id).or_insert(CachedVictim {
            name,
            first_action_at: now,
        });
    }

    /// Remove a victim after it exited or became a zombie.
    pub fn remove(&mut self, id: &ProcessId) {
        self.entries.remove(id);
    }

    /// Remove entries whose underlying process has died or become a zombie.
    pub fn prune_dead(&mut self, root: &SysRoot, logger: &Logger) {
        let to_remove: Vec<ProcessId> = self
            .entries
            .keys()
            .copied()
            .filter(|id| {
                matches!(
                    check_victim_state(root, *id),
                    VictimState::Dead | VictimState::Zombie
                )
            })
            .collect();

        for id in to_remove {
            logger.log(&format!("Remove pid {} from victim cache", id.pid));
            self.entries.remove(&id);
        }
    }

    /// Remove surviving entries older than `max_age_secs` so later unrelated events start fresh.
    pub fn expire_stale(&mut self, now: Instant, max_age_secs: f64, logger: &Logger) {
        let expired: Vec<ProcessId> = self
            .entries
            .iter()
            .filter_map(|(id, victim)| {
                let age = now
                    .saturating_duration_since(victim.first_action_at)
                    .as_secs_f64();
                (age > max_age_secs).then_some(*id)
            })
            .collect();

        for id in expired {
            logger.log(&format!("Expire pid {} from victim cache", id.pid));
            self.entries.remove(&id);
        }
    }

    /// Return the freshest cached victim within `victim_cache_time_secs`.
    pub fn freshest_valid(
        &self,
        now: Instant,
        victim_cache_time_secs: f64,
    ) -> Option<(ProcessId, &CachedVictim)> {
        self.entries
            .iter()
            .filter_map(|(id, victim)| {
                let age = now
                    .saturating_duration_since(victim.first_action_at)
                    .as_secs_f64();
                if age < victim_cache_time_secs {
                    Some((*id, victim, age))
                } else {
                    None
                }
            })
            .min_by(|left, right| left.2.total_cmp(&right.2))
            .map(|(id, victim, _)| (id, victim))
    }
}

/// Observed lifecycle state of a signaled victim.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VictimState {
    Dead,
    Alive,
    RunningZeroRss,
    Zombie,
}

/// Result of deciding whether to send `SIGTERM`, escalate to `SIGKILL`, or wait.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum ActionDecision {
    SendSignal(Signal),
    WaitSoftExit { elapsed_secs: f64 },
}

/// Decide the signal action for `victim_id` given the threshold level and cache state.
pub fn decide_action_signal(
    level: TriggerLevel,
    victim_id: ProcessId,
    cache: &VictimCache,
    max_soft_exit_time_secs: f64,
    now: Instant,
) -> Option<ActionDecision> {
    match level {
        TriggerLevel::Hard => Some(ActionDecision::SendSignal(Signal::Kill)),
        TriggerLevel::Soft => {
            if let Some(cached) = cache.get(&victim_id) {
                let elapsed = now
                    .saturating_duration_since(cached.first_action_at)
                    .as_secs_f64();
                if elapsed > max_soft_exit_time_secs {
                    Some(ActionDecision::SendSignal(Signal::Kill))
                } else {
                    Some(ActionDecision::WaitSoftExit {
                        elapsed_secs: elapsed,
                    })
                }
            } else {
                Some(ActionDecision::SendSignal(Signal::Term))
            }
        }
        TriggerLevel::None | TriggerLevel::Warn => None,
    }
}

/// Determine whether a tracked `(pid, starttime)` victim is alive, zero-RSS, zombie, or gone.
pub fn check_victim_state(root: &SysRoot, id: ProcessId) -> VictimState {
    let Ok(Some(stat)) = read_stat(root, id.pid) else {
        return VictimState::Dead;
    };
    if stat.starttime_ticks != id.starttime_ticks {
        return VictimState::Dead;
    }

    match stat.state {
        'Z' => VictimState::Zombie,
        'X' | 'x' => VictimState::Dead,
        _ => match read_statm_rss_pages(root, id.pid) {
            Ok(Some(rss_pages)) if rss_pages > 0 => VictimState::Alive,
            _ => VictimState::RunningZeroRss,
        },
    }
}

fn victim_still_alive(root: &SysRoot, id: ProcessId) -> bool {
    matches!(
        read_stat(root, id.pid),
        Ok(Some(stat)) if stat.starttime_ticks == id.starttime_ticks && !matches!(stat.state, 'Z' | 'X' | 'x')
    )
}

/// Scan `/proc` and return scored processes sorted by descending badness.
pub fn find_top_victims(
    root: &SysRoot,
    config: &Config,
    self_pid: u32,
) -> io::Result<Vec<ScoredProcess>> {
    let pids = list_pids(root)?;
    let mut scored = Vec::with_capacity(pids.len());

    for pid in pids {
        if pid == 1 || pid == self_pid {
            continue;
        }
        let Ok(Some(oom_score)) = read_oom_score(root, pid) else {
            continue;
        };
        if oom_score <= 0 {
            continue;
        }
        if let Some(entry) = score_process(root, pid, Some(oom_score), &config.scoring, self_pid) {
            scored.push(entry);
        }
    }

    scored.sort_by(|left, right| {
        right
            .badness
            .cmp(&left.badness)
            .then_with(|| right.oom_score.cmp(&left.oom_score))
            .then_with(|| right.pid.cmp(&left.pid))
    });

    Ok(scored)
}

/// Select a victim, recheck thresholds, and execute or dry-run the corrective action.
#[allow(clippy::too_many_arguments)]
pub fn apply_corrective_action(
    root: &SysRoot,
    config: &Config,
    mem_reader: &mut MemInfoReader,
    psi_reader: &mut PsiReader,
    psi_active: bool,
    monitor_state: &mut MonitorState,
    cache: &mut VictimCache,
    stats: &mut ActionStats,
    logger: &Logger,
    initial_eval: &Evaluation,
    self_pid: u32,
    dry_run: bool,
    kmsg_state: Option<&KmsgState>,
    runner: &CommandRunner,
    notifier: &mut Notifier,
    daemon_start: Instant,
) {
    logger.log(SEPARATOR_IN);
    let action_start = Instant::now();
    let min_sleep = Duration::from_secs_f64(config.poll.min_sleep_secs);

    if !check_post_oom_delay(kmsg_state, min_sleep, logger) {
        logger.log(SEPARATOR_OUT);
        return;
    }

    cache.expire_stale(action_start, cache_expiry_secs(config), logger);
    cache.prune_dead(root, logger);

    for reason in &initial_eval.reasons {
        logger.log(reason);
    }

    let Some((victim_id, victim_badness, victim_name)) =
        select_victim(root, config, cache, logger, self_pid, action_start)
    else {
        interruptible_sleep(min_sleep);
        logger.log(SEPARATOR_OUT);
        return;
    };
    let safe_name = sanitize_terminal_text(&victim_name);

    if !check_post_oom_delay(kmsg_state, min_sleep, logger) {
        logger.log(SEPARATOR_OUT);
        return;
    }

    logger.log("Recheck memory levels...");
    let recheck = match recheck_levels(
        root,
        config,
        mem_reader,
        psi_reader,
        psi_active,
        monitor_state,
    ) {
        Some(eval) => eval,
        None => {
            interruptible_sleep(min_sleep);
            logger.log(SEPARATOR_OUT);
            return;
        }
    };

    if recheck.level < TriggerLevel::Soft {
        logger.log("Thresholds are not exceeded now");
        interruptible_sleep(min_sleep);
        logger.log(SEPARATOR_OUT);
        return;
    }

    for reason in &recheck.reasons {
        logger.log(reason);
    }

    if victim_badness < config.action.min_badness {
        let elapsed_ms = action_start.elapsed().as_millis();
        logger.log(&format!(
            "victim (PID: {}, Name: {safe_name}) badness ({victim_badness}) < min_badness ({}); nothing to do; response time: {elapsed_ms}ms",
            victim_id.pid, config.action.min_badness
        ));
        stats.record("victim badness < min_badness");
        log_stats_if_enabled(config, stats, daemon_start, logger);
        interruptible_sleep(min_sleep);
        logger.log(SEPARATOR_OUT);
        return;
    }

    let now_decision = Instant::now();
    let signal = match decide_action_signal(
        recheck.level,
        victim_id,
        cache,
        config.action.max_soft_exit_time_secs,
        now_decision,
    ) {
        Some(ActionDecision::SendSignal(sig)) => {
            if recheck.level == TriggerLevel::Soft && sig == Signal::Kill {
                logger.log(&format!(
                    "max_soft_exit_time ({}s) exceeded for victim; escalating to SIGKILL",
                    config.action.max_soft_exit_time_secs
                ));
            }
            sig
        }
        Some(ActionDecision::WaitSoftExit { elapsed_secs }) => {
            logger.log(&format!(
                "max_soft_exit_time is not exceeded ({elapsed_secs:.1}s < {}s) for victim",
                config.action.max_soft_exit_time_secs
            ));
            let wait_secs = config.action.post_soft_action_delay_secs.min(
                (config.action.max_soft_exit_time_secs - elapsed_secs)
                    .max(config.poll.min_sleep_secs),
            );
            interruptible_sleep(Duration::from_secs_f64(wait_secs));
            logger.log(SEPARATOR_OUT);
            return;
        }
        None => {
            interruptible_sleep(min_sleep);
            logger.log(SEPARATOR_OUT);
            return;
        }
    };

    if config.verbosity.print_victim_status {
        match format_victim_info(root, config, victim_id, victim_badness, &victim_name) {
            Some(info) => logger.log(&info),
            None => {
                let msg = "Selected process died before corrective action";
                logger.log(msg);
                stats.record(msg);
                cache.remove(&victim_id);
                log_stats_if_enabled(config, stats, daemon_start, logger);
                interruptible_sleep(min_sleep);
                logger.log(SEPARATOR_OUT);
                return;
            }
        }
    }

    log_memory_summary(logger, &recheck.mem, psi_active.then_some(psi_reader));

    if !check_post_oom_delay(kmsg_state, min_sleep, logger) {
        logger.log(SEPARATOR_OUT);
        return;
    }

    let need_cgroups = (signal == Signal::Term && !config.action.soft_actions.is_empty())
        || (signal == Signal::Kill && !config.action.post_kill_exe.is_empty());
    let cgroups = if need_cgroups {
        if !victim_still_alive(root, victim_id) {
            let msg = "Selected process died before corrective action";
            logger.log(msg);
            stats.record(msg);
            cache.remove(&victim_id);
            log_stats_if_enabled(config, stats, daemon_start, logger);
            interruptible_sleep(min_sleep);
            logger.log(SEPARATOR_OUT);
            return;
        }
        read_cgroups(root, victim_id.pid)
            .ok()
            .flatten()
            .unwrap_or_default()
    } else {
        CgroupInfo::default()
    };
    let service = extract_service_name(&cgroups.v1, &cgroups.v2);

    let matched_soft = if signal == Signal::Term && !config.action.soft_actions.is_empty() {
        find_matching_soft_action(&config.action.soft_actions, &victim_name, &cgroups)
    } else {
        None
    };

    if dry_run {
        if let Some(rule) = matched_soft {
            match expand_template_args(&rule.command, victim_id.pid, &victim_name, service) {
                Ok(argv) => {
                    logger.log(&format!(
                        "[DRY-RUN] Would execute soft action for PID {} ({safe_name}): {argv:?}",
                        victim_id.pid
                    ));
                    stats.record(format!("[DRY-RUN] Executing command \"{}\"", rule.command));
                }
                Err(err) => {
                    logger.warn(&format!(
                        "Invalid soft action command '{}': {err}",
                        rule.command
                    ));
                    stats.record("[DRY-RUN] Invalid soft action command");
                    cache.record_soft(victim_id, victim_name, Instant::now());
                    log_stats_if_enabled(config, stats, daemon_start, logger);
                    interruptible_sleep(min_sleep);
                    logger.log(SEPARATOR_OUT);
                    return;
                }
            }
        } else {
            logger.log(&format!(
                "[DRY-RUN] Would send {signal} to PID {} ({safe_name})",
                victim_id.pid
            ));
            stats.record(format!("[DRY-RUN] Would send {signal} to {safe_name}"));
        }
        if signal == Signal::Kill && !config.action.post_kill_exe.is_empty() {
            match expand_template_args(
                &config.action.post_kill_exe,
                victim_id.pid,
                &victim_name,
                service,
            ) {
                Ok(argv) => {
                    logger.log(&format!("[DRY-RUN] Would execute post_kill_exe: {argv:?}"));
                }
                Err(err) => logger.warn(&format!("Invalid post_kill_exe command: {err}")),
            }
        }
        if config.notify.post_action_gui_notifications {
            logger.log("[DRY-RUN] Would send corrective action desktop notification");
        }
        if signal == Signal::Term {
            cache.record_soft(victim_id, victim_name, Instant::now());
        } else {
            cache.remove(&victim_id);
        }
        monitor_state.record_action(Instant::now());
        log_stats_if_enabled(config, stats, daemon_start, logger);
        interruptible_sleep(min_sleep);
        logger.log(SEPARATOR_OUT);
        return;
    }

    let timeout = Duration::from_secs_f64(config.action.exe_timeout_secs);

    let mut soft_command_executed: Option<String> = None;

    if let Some(rule) = matched_soft {
        logger.log(&format!(
            "Regexp '{}' matches {} for PID {} ({safe_name})",
            rule.raw_pattern,
            rule.field.as_str(),
            victim_id.pid
        ));
        if !victim_still_alive(root, victim_id) {
            let msg = "Selected process died before corrective action";
            logger.log(msg);
            stats.record(msg);
            cache.remove(&victim_id);
            log_stats_if_enabled(config, stats, daemon_start, logger);
            interruptible_sleep(min_sleep);
            logger.log(SEPARATOR_OUT);
            return;
        }
        let argv = match expand_template_args(&rule.command, victim_id.pid, &victim_name, service) {
            Ok(args) => args,
            Err(err) => {
                logger.warn(&format!(
                    "Invalid soft action command '{}': {err}",
                    rule.command
                ));
                stats.record("Invalid soft action command");
                cache.record_soft(victim_id, victim_name, Instant::now());
                log_stats_if_enabled(config, stats, daemon_start, logger);
                interruptible_sleep(min_sleep);
                logger.log(SEPARATOR_OUT);
                return;
            }
        };
        let rendered_cmd = argv.join(" ");
        logger.log(&format!(
            "Implementing corrective action:\n  Executing command: {argv:?}"
        ));
        match runner.spawn_command(argv, timeout, *logger) {
            Ok(_) => {
                stats.record(format!("Executing the command \"{}\"", rule.command));
                cache.record_soft(victim_id, victim_name.clone(), Instant::now());
                monitor_state.record_action(Instant::now());
                soft_command_executed = Some(rendered_cmd);
            }
            Err(err) => {
                logger.warn(&format!("Cannot execute soft action command: {err}"));
                stats.record("Cannot execute soft action command");
                cache.record_soft(victim_id, victim_name, Instant::now());
                log_stats_if_enabled(config, stats, daemon_start, logger);
                interruptible_sleep(min_sleep);
                logger.log(SEPARATOR_OUT);
                return;
            }
        }
    } else {
        logger.log(&format!(
            "Implementing corrective action:\n  Sending {signal} to PID {} ({safe_name})",
            victim_id.pid
        ));

        match send_signal_verified(root, victim_id.pid, victim_id.starttime_ticks, signal) {
            Ok(()) => {
                let response_ms = action_start.elapsed().as_millis();
                logger.log(&format!("OK; total response time: {response_ms}ms"));
                stats.record(format!("[ OK ] Sending {signal} to {safe_name}"));
                if signal == Signal::Term {
                    cache.record_soft(victim_id, victim_name.clone(), Instant::now());
                } else {
                    cache.remove(&victim_id);
                }
                monitor_state.record_action(Instant::now());
            }
            Err(SignalError::ProcessGone) => {
                let msg = "Selected process died before corrective action";
                logger.log(msg);
                stats.record(msg);
                cache.remove(&victim_id);
                log_stats_if_enabled(config, stats, daemon_start, logger);
                interruptible_sleep(min_sleep);
                logger.log(SEPARATOR_OUT);
                return;
            }
            Err(SignalError::PermissionDenied) => {
                let msg = "Cannot send a signal: PermissionError";
                logger.warn(msg);
                stats.record(msg);
                log_stats_if_enabled(config, stats, daemon_start, logger);
                interruptible_sleep(Duration::from_secs_f64(
                    config.action.post_soft_action_delay_secs,
                ));
                logger.log(SEPARATOR_OUT);
                return;
            }
            Err(SignalError::Other(err)) => {
                logger.error(&format!("Failed to send signal: {err}"));
                stats.record("Failed to send signal");
                log_stats_if_enabled(config, stats, daemon_start, logger);
                interruptible_sleep(Duration::from_secs_f64(
                    config.action.post_soft_action_delay_secs,
                ));
                logger.log(SEPARATOR_OUT);
                return;
            }
        }
    }

    wait_for_victim_exit(root, config, cache, victim_id, signal, logger);

    if let Ok(post_mem) = mem_reader.read() {
        let avail_mib = kib_to_mib(post_mem.effective_available_kib());
        let swap_mib = kib_to_mib(post_mem.swap_free_kib);
        logger.log(&format!(
            "Memory status after corrective action:\n  MemAvailable: {avail_mib} MiB, SwapFree: {swap_mib} MiB"
        ));
    }

    if signal == Signal::Kill && !config.action.post_kill_exe.is_empty() {
        logger.log(&format!(
            "Executing post_kill_exe: {}",
            config.action.post_kill_exe
        ));
        match expand_template_args(
            &config.action.post_kill_exe,
            victim_id.pid,
            &victim_name,
            service,
        ) {
            Ok(argv) => {
                if let Err(err) = runner.spawn_command(argv, timeout, *logger) {
                    logger.warn(&format!("Failed spawning post_kill_exe: {err}"));
                }
            }
            Err(err) => logger.warn(&format!("Invalid post_kill_exe command: {err}")),
        }
    }

    if config.notify.post_action_gui_notifications {
        let (title, body) = match soft_command_executed {
            Some(cmd) => format_custom_action_notification(
                victim_id.pid,
                &victim_name,
                &cmd,
                config.notify.hide_corrective_action_type,
            ),
            None => format_signal_notification(
                signal,
                victim_id.pid,
                &victim_name,
                config.notify.hide_corrective_action_type,
            ),
        };
        notifier.notify(root, &title, &body, &config.notify, logger);
    }

    log_stats_if_enabled(config, stats, daemon_start, logger);

    if signal == Signal::Term {
        let sleep_dur = if cache.get(&victim_id).is_some() {
            Duration::from_secs_f64(
                config
                    .action
                    .post_soft_action_delay_secs
                    .min(config.action.max_soft_exit_time_secs),
            )
        } else {
            min_sleep
        };
        interruptible_sleep(sleep_dur);
    }

    logger.log(SEPARATOR_OUT);
}

fn log_stats_if_enabled(
    config: &Config,
    stats: &ActionStats,
    daemon_start: Instant,
    logger: &Logger,
) {
    if config.verbosity.print_statistics {
        logger.log(&stats.format_summary(daemon_start.elapsed()));
    }
}

/// Compute age threshold after which surviving cached victims expire back to fresh handling.
pub fn cache_expiry_secs(config: &Config) -> f64 {
    let base = config
        .action
        .max_soft_exit_time_secs
        .max(config.action.victim_cache_time_secs)
        + config.action.max_soft_exit_time_secs
        + config.poll.max_sleep_secs;
    if config.psi.checking_enabled {
        let psi_window = config.action.post_soft_action_delay_secs
            + config
                .psi
                .excess_duration_secs
                .max(config.psi.post_action_delay_secs)
            + config.action.max_soft_exit_time_secs
            + (2.0 * config.poll.max_sleep_secs);
        base.max(psi_window)
    } else {
        base
    }
}

fn find_matching_soft_action<'a>(
    rules: &'a [SoftActionRule],
    name: &str,
    cgroups: &CgroupInfo,
) -> Option<&'a SoftActionRule> {
    rules.iter().find(|rule| {
        let target = match rule.field {
            SoftActionField::Name => name,
            SoftActionField::CgroupV1 => &cgroups.v1,
            SoftActionField::CgroupV2 => &cgroups.v2,
        };
        rule.regex.is_match(target)
    })
}

fn check_post_oom_delay(
    kmsg_state: Option<&KmsgState>,
    sleep_duration: Duration,
    logger: &Logger,
) -> bool {
    let Some(state) = kmsg_state else {
        return true;
    };
    let now = Instant::now();
    if state.is_post_oom_delay_exceeded(now, POST_OOM_DELAY_SECS) {
        return true;
    }
    if let Some(elapsed) = state.elapsed_since_last_oom(now) {
        logger.log(&format!(
            "Time since OOM: {elapsed:.3}s; post OOM delay ({POST_OOM_DELAY_SECS}s) is not exceeded"
        ));
    }
    interruptible_sleep(sleep_duration);
    false
}

fn select_victim(
    root: &SysRoot,
    config: &Config,
    cache: &VictimCache,
    logger: &Logger,
    self_pid: u32,
    now: Instant,
) -> Option<(ProcessId, i32, String)> {
    if let Some((cached_id, cached)) =
        cache.freshest_valid(now, config.action.victim_cache_time_secs)
        && victim_still_alive(root, cached_id)
        && let Some(scored) = score_process(root, cached_id.pid, None, &config.scoring, self_pid)
        && scored.oom_score > 0
        && scored.badness >= config.action.min_badness
    {
        logger.log(&format!(
            "New victim is cached victim {} ({})",
            cached_id.pid,
            sanitize_terminal_text(&cached.name)
        ));
        return Some((cached_id, scored.badness, cached.name.clone()));
    }

    let scan_start = Instant::now();
    if config.verbosity.print_proc_table {
        match format_tasks_table(
            root,
            &config.scoring,
            config.verbosity.extra_table_info,
            self_pid,
        ) {
            Ok(table) => logger.log(&table),
            Err(err) => logger.warn(&format!("failed to render tasks table: {err}")),
        }
    }

    let victims = match find_top_victims(root, config, self_pid) {
        Ok(list) => list,
        Err(err) => {
            logger.error(&format!("Failed scanning /proc for victims: {err}"));
            return None;
        }
    };

    let scan_ms = scan_start.elapsed().as_millis();
    logger.log(&format!(
        "Found {} tasks with non-zero oom_score (except init and self) in {scan_ms}ms",
        victims.len()
    ));

    if victims.is_empty() {
        return None;
    }
    if !config.verbosity.print_proc_table {
        logger.log(&format_top_badness(root, &victims, TOP_BADNESS_LIMIT));
    }

    for candidate in &victims {
        let Some(stat) = read_stat(root, candidate.pid).ok().flatten() else {
            continue;
        };
        if matches!(stat.state, 'Z' | 'X' | 'x') {
            continue;
        }
        let name = read_comm(root, candidate.pid)
            .ok()
            .flatten()
            .unwrap_or_default();
        let safe_name = sanitize_terminal_text(&name);
        logger.log(&format!(
            "Process with highest badness:\n  PID: {}, name: {safe_name}, badness: {}",
            candidate.pid, candidate.badness
        ));

        return Some((
            ProcessId {
                pid: candidate.pid,
                starttime_ticks: stat.starttime_ticks,
            },
            candidate.badness,
            name,
        ));
    }

    None
}

fn recheck_levels(
    root: &SysRoot,
    config: &Config,
    mem_reader: &mut MemInfoReader,
    psi_reader: &mut PsiReader,
    psi_active: bool,
    monitor_state: &mut MonitorState,
) -> Option<Evaluation> {
    let mem = mem_reader.read().ok()?;
    let zram_used_kib = if config.zram.checking_enabled {
        read_zram_used_kib(root)
    } else {
        0
    };
    let psi = if psi_active && should_sample_psi(config, &mem) {
        psi_reader.read().ok()
    } else {
        None
    };

    Some(monitor_state.evaluate(Instant::now(), config, mem, zram_used_kib, psi, psi_active))
}

fn wait_for_victim_exit(
    root: &SysRoot,
    config: &Config,
    cache: &mut VictimCache,
    victim_id: ProcessId,
    signal: Signal,
    logger: &Logger,
) {
    let base_wait = config.poll.min_sleep_secs / 4.0;
    let max_wait = if signal == Signal::Kill {
        base_wait + 10.0
    } else {
        base_wait
    };
    let start = Instant::now();

    while received_signal().is_none() {
        interruptible_sleep(EXIT_POLL_INTERVAL);
        if received_signal().is_some() {
            break;
        }
        let elapsed = start.elapsed().as_secs_f64();
        match check_victim_state(root, victim_id) {
            VictimState::Dead => {
                logger.log(&format!("The victim died in {elapsed:.3}s"));
                cache.remove(&victim_id);
                break;
            }
            VictimState::Zombie => {
                logger.log(&format!("The victim became a zombie in {elapsed:.3}s"));
                cache.remove(&victim_id);
                interruptible_sleep(Duration::from_secs_f64(
                    config.action.post_zombie_delay_secs,
                ));
                break;
            }
            VictimState::Alive | VictimState::RunningZeroRss => {
                if elapsed > max_wait {
                    logger.log(&format!(
                        "The victim did not respond to corrective action in {elapsed:.3}s"
                    ));
                    break;
                }
            }
        }
    }
}

fn format_victim_info(
    root: &SysRoot,
    config: &Config,
    victim_id: ProcessId,
    badness: i32,
    name: &str,
) -> Option<String> {
    let start = Instant::now();
    let pid = victim_id.pid;
    let stat = read_stat(root, pid).ok().flatten()?;
    if stat.starttime_ticks != victim_id.starttime_ticks {
        return None;
    }
    let status = read_status(root, pid).ok().flatten()?;
    let oom_score = read_oom_score(root, pid).ok().flatten()?;
    let oom_score_adj = read_oom_score_adj(root, pid).ok().flatten()?;
    let cgroups = read_cgroups(root, pid).ok().flatten().unwrap_or_default();
    let sid_name = read_comm(root, stat.session_id)
        .ok()
        .flatten()
        .map(|s| sanitize_terminal_text(&s))
        .unwrap_or_default();
    let lifetime = read_uptime_secs(root)
        .map(|up| format_duration(process_lifetime_secs(up, stat.starttime_ticks)))
        .unwrap_or_else(|_| "unknown".to_owned());

    let realpath = read_exe_realpath(root, pid)
        .ok()
        .flatten()
        .map(|s| sanitize_terminal_text(&s))
        .unwrap_or_default();
    let cwd = read_cwd_realpath(root, pid)
        .ok()
        .flatten()
        .map(|s| sanitize_terminal_text(&s))
        .unwrap_or_default();

    let detailed_rss = match (
        status.rss_anon_kib,
        status.rss_file_kib,
        status.rss_shmem_kib,
    ) {
        (Some(anon), Some(file), Some(shmem)) => format!(
            " (Anon: {}, File: {}, Shmem: {})",
            kib_to_mib(anon),
            kib_to_mib(file),
            kib_to_mib(shmem)
        ),
        _ => String::new(),
    };

    let ancestry = format_ancestry(root, pid, config.verbosity.max_victim_ancestry_depth);
    let cmdline_line = if config.verbosity.print_victim_cmdline {
        let cmd = read_cmdline(root, pid)
            .ok()
            .flatten()
            .map(|s| sanitize_terminal_text(&s))
            .unwrap_or_default();
        format!("\n  cmdline:   {cmd}")
    } else {
        String::new()
    };

    let safe_name = sanitize_terminal_text(name);
    let safe_cg1 = sanitize_terminal_text(&cgroups.v1);
    let safe_cg2 = sanitize_terminal_text(&cgroups.v2);
    let elapsed_ms = start.elapsed().as_millis();
    Some(format!(
        "Victim status (found in {elapsed_ms}ms):\n  \
         PID:       {pid}, name: {safe_name}, state: {}, EUID: {}, SID: {} ({sid_name}), lifetime: {lifetime}\n  \
         badness:   {badness}, oom_score: {oom_score}, oom_score_adj: {oom_score_adj}\n  \
         Vm, MiB:   Size: {}, RSS: {}{detailed_rss}, Swap: {}\n  \
         cgroup_v1: {safe_cg1}\n  \
         cgroup_v2: {safe_cg2}{ancestry}{cmdline_line}\n  \
         exe realpath: {realpath}\n  \
         cwd realpath: {cwd}",
        status.state,
        status.euid,
        stat.session_id,
        kib_to_mib(status.vm_size_kib),
        kib_to_mib(status.vm_rss_kib),
        kib_to_mib(status.vm_swap_kib),
    ))
}

fn format_ancestry(root: &SysRoot, pid: u32, max_depth: usize) -> String {
    let chain = read_ancestry(root, pid, max_depth);
    if chain.is_empty() {
        return String::new();
    }
    if max_depth == 1 {
        let (ppid, pname) = &chain[0];
        let safe_pname = sanitize_terminal_text(pname);
        return format!("\n  PPID:      {ppid} ({safe_pname})");
    }
    let formatted: Vec<String> = chain
        .iter()
        .map(|(ppid, pname)| format!("PID {ppid} ({})", sanitize_terminal_text(pname)))
        .collect();
    format!("\n  ancestry:  {}", formatted.join(" <= "))
}

fn log_memory_summary(logger: &Logger, mem: &MemorySnapshot, psi_reader: Option<&mut PsiReader>) {
    logger.log(&format!(
        "Memory info, MiB:\n  \
         total={}, used={}, free={}, available={}, shared={}, buffers={}, cache={}\n  \
         swap_total={}, swap_used={}, swap_free={}",
        kib_to_mib(mem.mem_total_kib),
        kib_to_mib(mem.mem_used_kib()),
        kib_to_mib(mem.mem_free_kib),
        kib_to_mib(mem.effective_available_kib()),
        kib_to_mib(mem.shmem_kib),
        kib_to_mib(mem.buffers_kib),
        kib_to_mib(mem.cache_kib()),
        kib_to_mib(mem.swap_total_kib),
        kib_to_mib(mem.swap_used_kib()),
        kib_to_mib(mem.swap_free_kib),
    ));

    if let Some(reader) = psi_reader
        && let Ok(psi) = reader.read()
    {
        logger.log(&format!(
            "Memory pressure (system-wide):\n  \
             some avg10={:.2} avg60={:.2} avg300={:.2}\n  \
             full avg10={:.2} avg60={:.2} avg300={:.2}",
            psi.some_avg10,
            psi.some_avg60,
            psi.some_avg300,
            psi.full_avg10,
            psi.full_avg60,
            psi.full_avg300,
        ));
    }
}
