use std::fmt::Write as _;

use crate::config::model::{
    BadnessField, BadnessRule, Config, ThresholdValue, format_kib_size, format_percent,
};

fn fmt_bool(value: bool) -> &'static str {
    if value { "True" } else { "False" }
}

/// Format the parsed and validated configuration for `--check` and startup output.
pub fn format_config(config: &Config, mem_total_kib: u64, swap_total_kib: u64) -> String {
    let mut out = String::with_capacity(2048);

    let _ = writeln!(out, "\n0. Check kernel messages for OOM events");
    let _ = writeln!(
        out,
        "    @check_kmsg:    <{}>",
        fmt_bool(config.kmsg.check_kmsg)
    );
    let _ = writeln!(
        out,
        "    @debug_kmsg:    <{}>",
        fmt_bool(config.kmsg.debug_kmsg)
    );

    let _ = writeln!(out, "\n1. Common zram settings");
    let _ = writeln!(
        out,
        "    zram_checking_enabled:   {}",
        fmt_bool(config.zram.checking_enabled)
    );

    let _ = writeln!(out, "\n2. Common PSI settings");
    let _ = writeln!(
        out,
        "    psi_checking_enabled:    {}",
        fmt_bool(config.psi.checking_enabled)
    );
    let _ = writeln!(
        out,
        "    psi_path:                {}",
        config.psi.path.display()
    );
    let _ = writeln!(out, "    psi_metrics:             {}", config.psi.metric);
    let _ = writeln!(
        out,
        "    psi_excess_duration:     {} sec",
        config.psi.excess_duration_secs
    );
    let _ = writeln!(
        out,
        "    psi_post_action_delay:   {} sec",
        config.psi.post_action_delay_secs
    );

    let _ = writeln!(out, "\n3. Poll rate");
    let _ = writeln!(
        out,
        "    fill_rate_mem:   {} MiB/s",
        config.poll.fill_rate_mem_kib_s / 1024.0
    );
    let _ = writeln!(
        out,
        "    fill_rate_swap:  {} MiB/s",
        config.poll.fill_rate_swap_kib_s / 1024.0
    );
    let _ = writeln!(
        out,
        "    fill_rate_zram:  {} MiB/s",
        config.poll.fill_rate_zram_kib_s / 1024.0
    );
    let _ = writeln!(
        out,
        "    max_sleep:       {} sec",
        config.poll.max_sleep_secs
    );
    let _ = writeln!(
        out,
        "    min_sleep:       {} sec",
        config.poll.min_sleep_secs
    );

    let _ = writeln!(out, "\n4. Warnings and notifications");
    let _ = writeln!(
        out,
        "    post_action_gui_notifications:  {}",
        fmt_bool(config.notify.post_action_gui_notifications)
    );
    let _ = writeln!(
        out,
        "    hide_corrective_action_type:    {}",
        fmt_bool(config.notify.hide_corrective_action_type)
    );
    let _ = writeln!(
        out,
        "    low_memory_warnings_enabled:    {}",
        fmt_bool(config.notify.low_memory_warnings_enabled)
    );
    let _ = writeln!(
        out,
        "    warning_exe:                    {}",
        config.notify.warning_exe
    );
    let _ = writeln!(
        out,
        "    warning_threshold_min_mem:      {}",
        format_resolved_threshold(config.thresholds.warn_min_mem, mem_total_kib)
    );
    let _ = writeln!(
        out,
        "    warning_threshold_min_swap:     {}",
        format_resolved_threshold(config.thresholds.warn_min_swap, swap_total_kib)
    );
    let _ = writeln!(
        out,
        "    warning_threshold_max_zram:     {}",
        format_resolved_threshold(config.thresholds.warn_max_zram, mem_total_kib)
    );
    let _ = writeln!(
        out,
        "    warning_threshold_max_psi:      {}",
        config.thresholds.warn_max_psi
    );
    let _ = writeln!(
        out,
        "    min_post_warning_delay:         {} sec",
        config.notify.min_post_warning_delay_secs
    );
    let _ = writeln!(
        out,
        "    env_cache_time:                 {} sec",
        config.notify.env_cache_time_secs
    );

    let _ = writeln!(out, "\n5. Soft threshold");
    let _ = writeln!(
        out,
        "    soft_threshold_min_mem:   {}",
        format_resolved_threshold(config.thresholds.soft_min_mem, mem_total_kib)
    );
    let _ = writeln!(
        out,
        "    soft_threshold_min_swap:  {}",
        format_resolved_threshold(config.thresholds.soft_min_swap, swap_total_kib)
    );
    let _ = writeln!(
        out,
        "    soft_threshold_max_zram:  {}",
        format_resolved_threshold(config.thresholds.soft_max_zram, mem_total_kib)
    );
    let _ = writeln!(
        out,
        "    soft_threshold_max_psi:   {}",
        config.thresholds.soft_max_psi
    );

    let _ = writeln!(out, "\n6. Hard threshold");
    let _ = writeln!(
        out,
        "    hard_threshold_min_mem:   {}",
        format_resolved_threshold(config.thresholds.hard_min_mem, mem_total_kib)
    );
    let _ = writeln!(
        out,
        "    hard_threshold_min_swap:  {}",
        format_resolved_threshold(config.thresholds.hard_min_swap, swap_total_kib)
    );
    let _ = writeln!(
        out,
        "    hard_threshold_max_zram:  {}",
        format_resolved_threshold(config.thresholds.hard_max_zram, mem_total_kib)
    );
    let _ = writeln!(
        out,
        "    hard_threshold_max_psi:   {}",
        config.thresholds.hard_max_psi
    );

    let _ = writeln!(
        out,
        "\n7. Customize victim selection: adjusting badness of processes"
    );
    let _ = writeln!(
        out,
        "    ignore_positive_oom_score_adj:  {}",
        fmt_bool(config.scoring.ignore_positive_oom_score_adj)
    );
    format_badness_group(
        &mut out,
        &config.scoring.rules,
        BadnessField::Name,
        "7.2.1. Process names",
    );
    format_badness_group(
        &mut out,
        &config.scoring.rules,
        BadnessField::CgroupV1,
        "7.2.2. CGroup_v1",
    );
    format_badness_group(
        &mut out,
        &config.scoring.rules,
        BadnessField::CgroupV2,
        "7.2.3. CGroup_v2",
    );
    format_badness_group(
        &mut out,
        &config.scoring.rules,
        BadnessField::Uid,
        "7.2.4. eUIDs",
    );
    format_badness_group(
        &mut out,
        &config.scoring.rules,
        BadnessField::Realpath,
        "7.2.5. Exe realpath",
    );
    format_badness_group(
        &mut out,
        &config.scoring.rules,
        BadnessField::Cwd,
        "7.2.6. Cwd realpath",
    );
    format_badness_group(
        &mut out,
        &config.scoring.rules,
        BadnessField::Cmdline,
        "7.2.7. Cmdlines",
    );
    format_badness_group(
        &mut out,
        &config.scoring.rules,
        BadnessField::Environ,
        "7.2.8. Environ",
    );

    let _ = writeln!(out, "\n8. Customize soft corrective actions");
    if config.action.soft_actions.is_empty() {
        let _ = writeln!(out, "    (not set)");
    } else {
        for rule in &config.action.soft_actions {
            let _ = writeln!(
                out,
                "    {:<10} {:<16} {}",
                rule.field.as_str(),
                rule.raw_pattern,
                rule.command
            );
        }
    }

    let _ = writeln!(out, "\n9. Misc");
    let _ = writeln!(
        out,
        "    max_soft_exit_time:         {} sec",
        config.action.max_soft_exit_time_secs
    );
    let _ = writeln!(
        out,
        "    post_kill_exe:              {}",
        config.action.post_kill_exe
    );
    let _ = writeln!(
        out,
        "    min_badness:                {}",
        config.action.min_badness
    );
    let _ = writeln!(
        out,
        "    post_soft_action_delay:     {} sec",
        config.action.post_soft_action_delay_secs
    );
    let _ = writeln!(
        out,
        "    post_zombie_delay:          {} sec",
        config.action.post_zombie_delay_secs
    );
    let _ = writeln!(
        out,
        "    victim_cache_time:          {} sec",
        config.action.victim_cache_time_secs
    );
    let _ = writeln!(
        out,
        "    exe_timeout:                {} sec",
        config.action.exe_timeout_secs
    );

    let _ = writeln!(out, "\n10. Verbosity");
    let _ = writeln!(
        out,
        "    print_config_at_startup:    {}",
        fmt_bool(config.verbosity.print_config_at_startup)
    );
    let _ = writeln!(
        out,
        "    print_mem_check_results:    {}",
        fmt_bool(config.verbosity.print_mem_check_results)
    );
    let _ = writeln!(
        out,
        "    min_mem_report_interval:    {} sec",
        config.verbosity.min_mem_report_interval_secs
    );
    let _ = writeln!(
        out,
        "    print_proc_table:           {}",
        fmt_bool(config.verbosity.print_proc_table)
    );
    let _ = writeln!(
        out,
        "    extra_table_info:           {}",
        config.verbosity.extra_table_info.as_str()
    );
    let _ = writeln!(
        out,
        "    print_victim_status:        {}",
        fmt_bool(config.verbosity.print_victim_status)
    );
    let _ = writeln!(
        out,
        "    print_victim_cmdline:       {}",
        fmt_bool(config.verbosity.print_victim_cmdline)
    );
    let _ = writeln!(
        out,
        "    max_victim_ancestry_depth:  {}",
        config.verbosity.max_victim_ancestry_depth
    );
    let _ = writeln!(
        out,
        "    print_statistics:           {}",
        fmt_bool(config.verbosity.print_statistics)
    );
    let _ = writeln!(
        out,
        "    debug_psi:                  {}",
        fmt_bool(config.verbosity.debug_psi)
    );
    let _ = writeln!(
        out,
        "    debug_gui_notifications:    {}",
        fmt_bool(config.notify.debug_gui_notifications)
    );
    let _ = writeln!(
        out,
        "    debug_sleep:                {}",
        fmt_bool(config.verbosity.debug_sleep)
    );
    let _ = writeln!(
        out,
        "    debug_threading:            {}",
        fmt_bool(config.deferred.debug_threading)
    );
    let _ = writeln!(
        out,
        "    separate_log:               {}",
        fmt_bool(config.deferred.separate_log)
    );

    out
}

fn format_resolved_threshold(threshold: ThresholdValue, total_kib: u64) -> String {
    if total_kib == 0 {
        return threshold.to_string();
    }
    let size = format_kib_size(threshold.resolve_kib(total_kib));
    let pct_str = match threshold {
        ThresholdValue::Percent(pct) => format_percent(pct),
        ThresholdValue::KiB(_) => format!(
            "{:.1} %",
            threshold.resolve_percent(total_kib).unwrap_or(0.0)
        ),
    };
    format!("{size}, {pct_str}")
}

fn format_badness_group(out: &mut String, rules: &[BadnessRule], field: BadnessField, title: &str) {
    let _ = writeln!(out, "{title}");
    let matching: Vec<&BadnessRule> = rules.iter().filter(|rule| rule.field == field).collect();
    if matching.is_empty() {
        let _ = writeln!(out, "    (not set)");
    } else {
        let _ = writeln!(out, "    badness_adj:  regexp:");
        for rule in matching {
            let _ = writeln!(out, "    {:>12}  {}", rule.adjustment, rule.raw_pattern);
        }
    }
}
