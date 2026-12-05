use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::{Duration, Instant};

use oxihang::action::exec::{CommandRunner, inspect_command_template, split_command_args};
use oxihang::action::notify::{Notifier, format_low_memory_warning};
use oxihang::cli::{CliAction, GenerateProfile, HELP_TEXT, VERSION_STRING, parse_args};
use oxihang::config::{
    BadnessField, Config, ExtraTableInfo, format_config, generate_config, parse_config_file,
};
use oxihang::engine::monitor::{
    Evaluation, MonitorState, TriggerLevel, compute_sleep_duration, should_sample_psi,
};
use oxihang::engine::table::format_tasks_table;
use oxihang::engine::victim::{VictimCache, apply_corrective_action, cache_expiry_secs};
use oxihang::logging::{ActionStats, Logger};
use oxihang::sys::kmsg::{KmsgOomEvent, KmsgState, start_kmsg_watcher};
use oxihang::sys::meminfo::{MemInfoReader, MemorySnapshot, kib_to_mib, pct_of};
use oxihang::sys::os::{
    current_pid, effective_uid, install_shutdown_handlers, interruptible_sleep, lock_memory,
    process_cpu_time_secs, protect_self_from_oom, received_signal,
};
use oxihang::sys::proc::read_oom_score;
use oxihang::sys::psi::PsiReader;
use oxihang::sys::root::SysRoot;
use oxihang::sys::zram::read_zram_used_kib;

fn write_stdout_line(text: &str) {
    let mut stdout = io::stdout().lock();
    let _ = writeln!(stdout, "{text}");
}

fn main() -> ExitCode {
    let logger = Logger::new();
    let action = match parse_args(std::env::args_os().skip(1)) {
        Ok(parsed) => parsed,
        Err(err) => {
            logger.error(&err.to_string());
            let mut stderr = io::stderr().lock();
            let _ = writeln!(stderr, "\n{HELP_TEXT}");
            return ExitCode::from(1);
        }
    };

    match action {
        CliAction::Help => {
            write_stdout_line(HELP_TEXT);
            ExitCode::SUCCESS
        }
        CliAction::Version => {
            write_stdout_line(VERSION_STRING);
            ExitCode::SUCCESS
        }
        CliAction::Check { config_path } => run_check(&config_path, &logger),
        CliAction::Tasks { config_path } => run_tasks(&config_path, &logger),
        CliAction::Monitor {
            config_path,
            dry_run,
        } => run_monitor(&config_path, dry_run, &logger),
        CliAction::GenerateConfig {
            profile,
            output_path,
        } => run_generate_config(profile, output_path.as_deref(), &logger),
    }
}

fn load_system_and_config(
    config_path: &Path,
    logger: &Logger,
) -> Option<(SysRoot, MemInfoReader, Config, u64, u64)> {
    let root = SysRoot::system();
    let mut mem_reader = match MemInfoReader::new(&root) {
        Ok(reader) => reader,
        Err(err) => {
            logger.error(&format!("Failed to open /proc/meminfo: {err}"));
            return None;
        }
    };
    let snapshot = match mem_reader.read() {
        Ok(mem) => mem,
        Err(err) => {
            logger.error(&format!("Failed to read /proc/meminfo: {err}"));
            return None;
        }
    };
    let config = match parse_config_file(config_path, snapshot.mem_total_kib) {
        Ok(cfg) => cfg,
        Err(err) => {
            logger.error(&format!("Invalid config: {err}"));
            return None;
        }
    };
    if let Err(err) = config.validate_swap_thresholds(snapshot.swap_total_kib) {
        logger.error(&format!("Invalid config: {err}"));
        return None;
    }

    Some((
        root,
        mem_reader,
        config,
        snapshot.mem_total_kib,
        snapshot.swap_total_kib,
    ))
}

fn display_config_path(path: &Path) -> String {
    fs::canonicalize(path)
        .unwrap_or_else(|_| path.to_path_buf())
        .display()
        .to_string()
}

fn config_uses_proc_paths(config: &Config, include_victim_status: bool) -> bool {
    (include_victim_status && config.verbosity.print_victim_status)
        || matches!(
            config.verbosity.extra_table_info,
            ExtraTableInfo::Realpath | ExtraTableInfo::Cwd
        )
        || config
            .scoring
            .rules
            .iter()
            .any(|rule| matches!(rule.field, BadnessField::Realpath | BadnessField::Cwd))
}

fn check_permissions(
    root: &SysRoot,
    logger: &Logger,
    check_ptrace_perm: bool,
    check_signal_perm: bool,
) -> bool {
    if check_ptrace_perm && let Err(err) = fs::read_link(root.proc_path("1/exe")) {
        if err.kind() == io::ErrorKind::PermissionDenied {
            logger.warn(&format!(
                "cannot inspect /proc/1/exe (missing CAP_SYS_PTRACE: {err}); exe/cwd path matching for privileged processes will be unavailable"
            ));
        } else {
            logger.warn(&format!("cannot inspect /proc/1/exe: {err}"));
        }
    }

    if check_signal_perm {
        // SAFETY: signal 0 validates permission to signal PID 1 without delivering a signal.
        if unsafe { libc::kill(1, 0) } != 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EPERM) {
                logger.warn(&format!(
                    "cannot send signals to privileged processes: {err}"
                ));
            }
        }
    }

    match read_oom_score(root, 1) {
        Ok(Some(_)) => true,
        Ok(None) => {
            logger.error(
                "Cannot read /proc/1/oom_score: file missing or hidden (check /proc hidepid)",
            );
            false
        }
        Err(err) => {
            logger.error(&format!("Cannot read /proc/1/oom_score: {err}"));
            false
        }
    }
}

fn executable_exists(program: &str) -> bool {
    let is_exec_file = |path: &Path| {
        fs::metadata(path).is_ok_and(|meta| meta.is_file() && (meta.mode() & 0o111) != 0)
    };
    if program.contains('/') {
        return is_exec_file(Path::new(program));
    }
    let Some(path_var) = std::env::var_os("PATH") else {
        return false;
    };
    std::env::split_paths(&path_var).any(|dir| is_exec_file(&dir.join(program)))
}

fn warn_if_command_issues(key: &str, template: &str, supports_placeholders: bool, logger: &Logger) {
    if template.is_empty() {
        return;
    }
    if let Ok(inspection) = inspect_command_template(template, supports_placeholders) {
        if let Some(prog) = inspection.literal_program
            && !executable_exists(&prog)
        {
            logger.warn(&format!(
                "Executable '{prog}' in {key} was not found or is not executable"
            ));
        }
        let hint = if supports_placeholders {
            "only $PID, $NAME, $SERVICE are expanded"
        } else {
            "no shell or placeholder expansion"
        };
        for var in inspection.unexpanded_vars {
            logger.warn(&format!(
                "Unexpanded variable '{var}' in {key} will be passed literally ({hint})"
            ));
        }
    }
}

fn emit_config_warnings(
    config: &Config,
    mem_total_kib: u64,
    swap_total_kib: u64,
    logger: &Logger,
    check_psi_read: bool,
) {
    for warning in config.validation_warnings(mem_total_kib, swap_total_kib) {
        logger.warn(&warning);
    }
    warn_if_command_issues("warning_exe", &config.notify.warning_exe, false, logger);
    warn_if_command_issues("post_kill_exe", &config.action.post_kill_exe, true, logger);
    for rule in &config.action.soft_actions {
        warn_if_command_issues("@SOFT_ACTION_RE_*", &rule.command, true, logger);
    }
    if check_psi_read
        && config.psi.checking_enabled
        && let Err(err) = PsiReader::new(&config.psi.path).read()
    {
        logger.warn(&format!(
            "PSI metrics unavailable at {}: {err}",
            config.psi.path.display()
        ));
    }
}

fn run_generate_config(
    profile: GenerateProfile,
    output_path: Option<&Path>,
    logger: &Logger,
) -> ExitCode {
    let root = SysRoot::system();
    let generated = match generate_config(&root, profile) {
        Ok(cfg) => cfg,
        Err(err) => {
            logger.error(&format!("Failed to generate config: {err}"));
            return ExitCode::from(1);
        }
    };

    let Some(path) = output_path else {
        let mut stdout = io::stdout().lock();
        if let Err(err) = stdout
            .write_all(generated.content.as_bytes())
            .and_then(|()| stdout.flush())
            && err.kind() != io::ErrorKind::BrokenPipe
        {
            logger.error(&format!("Failed writing config to stdout: {err}"));
            return ExitCode::from(1);
        }
        return ExitCode::SUCCESS;
    };

    let mut file = match OpenOptions::new().write(true).create_new(true).open(path) {
        Ok(file) => file,
        Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
            logger.error(&format!(
                "Refusing to overwrite existing path '{}'; remove it first or omit -c to print to stdout",
                path.display()
            ));
            return ExitCode::from(1);
        }
        Err(err) => {
            logger.error(&format!("Failed creating '{}': {err}", path.display()));
            return ExitCode::from(1);
        }
    };

    if let Err(err) = file.write_all(generated.content.as_bytes()) {
        let _ = fs::remove_file(path);
        logger.error(&format!("Failed writing '{}': {err}", path.display()));
        return ExitCode::from(1);
    }

    logger.log(&format!(
        "Generated {} config at {}",
        generated.profile.as_str(),
        display_config_path(path)
    ));
    ExitCode::SUCCESS
}

fn run_check(config_path: &Path, logger: &Logger) -> ExitCode {
    let Some((_root, _mem_reader, config, mem_total_kib, swap_total_kib)) =
        load_system_and_config(config_path, logger)
    else {
        return ExitCode::from(1);
    };

    logger.log(&format!(
        "Checking config {}",
        display_config_path(config_path)
    ));
    logger.log(&format_config(&config, mem_total_kib, swap_total_kib));
    emit_config_warnings(&config, mem_total_kib, swap_total_kib, logger, true);
    logger.log("config is OK");
    ExitCode::SUCCESS
}

fn run_tasks(config_path: &Path, logger: &Logger) -> ExitCode {
    let Some((root, _mem_reader, config, _mem_total_kib, _swap_total_kib)) =
        load_system_and_config(config_path, logger)
    else {
        return ExitCode::from(1);
    };

    if !check_permissions(&root, logger, config_uses_proc_paths(&config, false), false) {
        return ExitCode::from(1);
    }

    match format_tasks_table(
        &root,
        &config.scoring,
        config.verbosity.extra_table_info,
        current_pid(),
    ) {
        Ok(table) => {
            logger.log(&table);
            ExitCode::SUCCESS
        }
        Err(err) => {
            logger.error(&format!("Failed to build tasks table: {err}"));
            ExitCode::from(1)
        }
    }
}

fn run_monitor(config_path: &Path, dry_run: bool, logger: &Logger) -> ExitCode {
    let start_instant = Instant::now();
    let Some((root, mut mem_reader, config, mem_total_kib, swap_total_kib)) =
        load_system_and_config(config_path, logger)
    else {
        return ExitCode::from(1);
    };

    let mode_tag = if dry_run { " [DRY-RUN]" } else { "" };
    logger.log(&format!(
        "Starting oxihang{mode_tag} with config {}",
        display_config_path(config_path)
    ));

    if config.verbosity.print_config_at_startup {
        logger.log(&format_config(&config, mem_total_kib, swap_total_kib));
    }

    emit_config_warnings(&config, mem_total_kib, swap_total_kib, logger, false);

    if mem_reader.has_zfs() {
        logger.warn("ZFS detected; adding reclaimable ARC memory to available memory");
    }

    if effective_uid() == 0
        && let Err(err) = protect_self_from_oom()
    {
        logger.warn(&format!(
            "cannot set /proc/self/oom_score_adj to -1000: {err}"
        ));
    }

    if let Err(err) = lock_memory() {
        logger.warn(&format!("cannot lock process memory (mlockall): {err}"));
    }

    if !check_permissions(&root, logger, config_uses_proc_paths(&config, true), true) {
        return ExitCode::from(1);
    }

    if let Err(err) = install_shutdown_handlers() {
        logger.error(&format!("Failed to install signal handlers: {err}"));
        return ExitCode::from(1);
    }

    let mut psi_reader = PsiReader::new(&config.psi.path);
    let psi_active = if config.psi.checking_enabled {
        match psi_reader.read() {
            Ok(_) => true,
            Err(err) => {
                logger.warn(&format!(
                    "PSI metrics unavailable at {}: {err}",
                    config.psi.path.display()
                ));
                false
            }
        }
    } else {
        false
    };

    let self_pid = current_pid();
    let kmsg_state = Arc::new(KmsgState::new(start_instant));
    let kmsg_handle = if config.kmsg.check_kmsg {
        start_kmsg_watcher(
            Path::new("/dev/kmsg"),
            Arc::clone(&kmsg_state),
            config.kmsg.debug_kmsg,
            *logger,
        )
    } else {
        None
    };

    let mut monitor_state = MonitorState::new(start_instant);
    let mut victim_cache = VictimCache::new();
    let mut stats = ActionStats::new();
    let command_runner = CommandRunner::new();
    let mut notifier = Notifier::new();
    let mut last_warning_at: Option<Instant> = None;
    let mut last_report_at = start_instant;
    let mut prev_free_kib = mem_reader
        .read()
        .map(|snap| {
            snap.effective_available_kib()
                .saturating_add(snap.swap_free_kib)
        })
        .unwrap_or(0);
    let mut first_report_pending = true;

    logger.log("Monitoring has started!");
    logger.flush();

    loop {
        if let Some(signal) = received_signal() {
            kmsg_state.request_stop();
            if let Some(handle) = kmsg_handle {
                let _ = handle.join();
            }
            drain_kmsg_events(&kmsg_state, &mut monitor_state, &mut stats);

            logger.log(&format!("Got the {signal} signal"));
            if config.verbosity.print_statistics {
                logger.log(&stats.format_summary(start_instant.elapsed()));
            }
            let wall_secs = start_instant.elapsed().as_secs_f64().max(1e-6);
            let cpu_secs = process_cpu_time_secs();
            let cpu_pct = (cpu_secs / wall_secs) * 100.0;
            logger.log(&format!(
                "Process time: {cpu_secs:.2}s (average: {cpu_pct:.2}%); exit."
            ));
            logger.flush();
            return ExitCode::SUCCESS;
        }

        let invoked_oom = drain_kmsg_events(&kmsg_state, &mut monitor_state, &mut stats);
        if invoked_oom > 0 && config.notify.post_action_gui_notifications && !dry_run {
            notifier.notify(
                &root,
                "kmsg: Out of memory!",
                "invoked oom-killer",
                &config.notify,
                logger,
            );
        }

        let mem = match mem_reader.read() {
            Ok(snap) => snap,
            Err(err) => {
                logger.error(&format!("Failed reading memory info: {err}"));
                interruptible_sleep(Duration::from_secs_f64(config.poll.min_sleep_secs));
                continue;
            }
        };

        let zram_used_kib = if config.zram.checking_enabled {
            read_zram_used_kib(&root)
        } else {
            0
        };

        let psi = if psi_active && should_sample_psi(&config, &mem) {
            psi_reader.read().ok()
        } else {
            None
        };

        let now = Instant::now();
        let eval = monitor_state.evaluate(now, &config, mem, zram_used_kib, psi, psi_active);

        for line in &eval.psi_debug_lines {
            logger.log(line);
        }

        if config.verbosity.print_mem_check_results {
            let elapsed = now.saturating_duration_since(last_report_at).as_secs_f64();
            if first_report_pending || elapsed >= config.verbosity.min_mem_report_interval_secs {
                log_periodic_mem_report(
                    logger,
                    &eval,
                    &mut prev_free_kib,
                    elapsed,
                    first_report_pending,
                );
                last_report_at = now;
                first_report_pending = false;
            }
        }

        if eval.level < TriggerLevel::Soft && !victim_cache.is_empty() {
            victim_cache.expire_stale(now, cache_expiry_secs(&config), logger);
        }

        if eval.level >= TriggerLevel::Soft {
            apply_corrective_action(
                &root,
                &config,
                &mut mem_reader,
                &mut psi_reader,
                psi_active,
                &mut monitor_state,
                &mut victim_cache,
                &mut stats,
                logger,
                &eval,
                self_pid,
                dry_run,
                config.kmsg.check_kmsg.then_some(kmsg_state.as_ref()),
                &command_runner,
                &mut notifier,
                start_instant,
            );
            logger.flush();
            continue;
        }

        if eval.level == TriggerLevel::Warn && config.notify.low_memory_warnings_enabled {
            let delay_elapsed = last_warning_at
                .map(|prev| {
                    now.saturating_duration_since(prev).as_secs_f64()
                        >= config.notify.min_post_warning_delay_secs
                })
                .unwrap_or(true);
            if delay_elapsed {
                last_warning_at = Some(now);
                handle_low_memory_warning(
                    &root,
                    &config,
                    &eval.mem,
                    &command_runner,
                    &mut notifier,
                    dry_run,
                    logger,
                );
            }
        }

        let sleep_dur = compute_sleep_duration(&config, &eval.mem, eval.zram_used_kib);
        if config.verbosity.debug_sleep {
            logger.log(&format!("Sleep {:.2}s", sleep_dur.as_secs_f64()));
        }
        logger.flush();
        interruptible_sleep(sleep_dur);
    }
}

fn handle_low_memory_warning(
    root: &SysRoot,
    config: &Config,
    mem: &MemorySnapshot,
    runner: &CommandRunner,
    notifier: &mut Notifier,
    dry_run: bool,
    logger: &Logger,
) {
    logger.log("Warning threshold exceeded");
    let avail_mib = kib_to_mib(mem.effective_available_kib());
    let swap_mib = kib_to_mib(mem.swap_free_kib);
    logger.log(&format!(
        "Memory info, MiB:\n  available={avail_mib}, swap_free={swap_mib}"
    ));

    if !config.notify.warning_exe.is_empty() {
        match split_command_args(&config.notify.warning_exe) {
            Ok(argv) => {
                if dry_run {
                    logger.log(&format!("[DRY-RUN] Would execute warning_exe: {argv:?}"));
                } else {
                    let timeout = Duration::from_secs_f64(config.action.exe_timeout_secs);
                    if let Err(err) = runner.spawn_command(argv, timeout, *logger) {
                        logger.warn(&format!("Failed spawning warning_exe: {err}"));
                    }
                }
            }
            Err(err) => logger.warn(&format!("Invalid warning_exe command: {err}")),
        }
    } else if dry_run {
        logger.log("[DRY-RUN] Would send low-memory desktop notification");
    } else {
        let (title, body) = format_low_memory_warning(mem);
        notifier.notify(root, &title, &body, &config.notify, logger);
    }
}

fn drain_kmsg_events(
    kmsg_state: &KmsgState,
    monitor_state: &mut MonitorState,
    stats: &mut ActionStats,
) -> u64 {
    let delta = kmsg_state.drain_event_counts();
    for _ in 0..delta.oom_kill {
        stats.record(KmsgOomEvent::OutOfMemoryKill.stat_label());
    }
    for _ in 0..delta.oom_reaper {
        stats.record(KmsgOomEvent::OomReaper.stat_label());
    }
    for _ in 0..delta.cgroup_oom {
        stats.record(KmsgOomEvent::CgroupOomGroupKill.stat_label());
    }
    for _ in 0..delta.invoked_oom {
        stats.record(KmsgOomEvent::InvokedOomKiller.stat_label());
    }
    if let Some(ts) = kmsg_state.last_action_instant() {
        monitor_state.sync_external_action(ts.min(Instant::now()));
    }
    delta.invoked_oom
}

fn log_periodic_mem_report(
    logger: &Logger,
    eval: &Evaluation,
    prev_free_kib: &mut u64,
    elapsed_secs: f64,
    is_first: bool,
) {
    let mem = &eval.mem;
    let avail_kib = mem.effective_available_kib();
    let total_free_kib = avail_kib.saturating_add(mem.swap_free_kib);
    let dmem_mib_s = if is_first || elapsed_secs <= 0.0 {
        0.0
    } else {
        ((total_free_kib as f64) - (*prev_free_kib as f64)) / 1024.0 / elapsed_secs
    };
    let dmem_rounded = dmem_mib_s.round();
    let dmem_display = if dmem_rounded == 0.0 {
        0.0
    } else {
        dmem_rounded
    };
    *prev_free_kib = total_free_kib;

    let psi_prefix = match eval.psi_value {
        Some(val) => format!("PSI: {val:>6.2} | "),
        None => String::new(),
    };

    let avail_mib = kib_to_mib(avail_kib);
    let avail_pct = pct_of(avail_kib, mem.mem_total_kib);

    if mem.swap_total_kib == 0 && eval.zram_used_kib == 0 {
        logger.log(&format!(
            "{psi_prefix}MemAvail: {avail_mib} M, {avail_pct:4.1} % | dMem: {dmem_display:>5.0} M/s"
        ));
    } else {
        let swap_mib = kib_to_mib(mem.swap_free_kib);
        let swap_pct = pct_of(mem.swap_free_kib, mem.swap_total_kib);
        if eval.zram_used_kib == 0 {
            logger.log(&format!(
                "{psi_prefix}MemAvail: {avail_mib} M, {avail_pct:4.1} % | SwapFree: {swap_mib} M, {swap_pct:5.1} % | dMem: {dmem_display:>5.0} M/s"
            ));
        } else {
            let zram_mib = kib_to_mib(eval.zram_used_kib);
            let zram_pct = pct_of(eval.zram_used_kib, mem.mem_total_kib);
            logger.log(&format!(
                "{psi_prefix}MemAvail: {avail_mib} M, {avail_pct:4.1} % | SwapFree: {swap_mib} M, {swap_pct:5.1} % | MemUsedZram: {zram_mib} M, {zram_pct:4.1} % | dMem: {dmem_display:>5.0} M/s"
            ));
        }
    }
}
