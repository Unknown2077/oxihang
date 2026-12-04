use std::collections::HashMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use regex::Regex;
use thiserror::Error;

use crate::action::exec::split_command_args;
use crate::config::model::{
    ActionConfig, BadnessField, BadnessRule, Config, DeferredConfig, ExtraTableInfo, KmsgConfig,
    NotifyConfig, PollConfig, PsiConfig, ScoringConfig, SoftActionField, SoftActionRule,
    ThresholdValue, ThresholdsConfig, VerbosityConfig, ZramConfig,
};
use crate::sys::psi::PsiMetric;

const OPT_SEPARATOR: &str = "///";
const KIB_PER_MIB: f64 = 1024.0;
const MAX_DURATION_SECS: f64 = 86_400.0;
const MAX_FILL_RATE_MIB_S: f64 = 1_000_000.0;
const MAX_THRESHOLD_MIB: f64 = 1e12;
const MAX_BADNESS_ADJ: i32 = 10_000;
const MAX_MIN_BADNESS: i32 = 10_000;
const MAX_ANCESTRY_DEPTH: i32 = 256;

/// Errors returned while reading, parsing, or validating configuration files.
#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("cannot read config file '{path}': {source}")]
    Io { path: PathBuf, source: io::Error },
    #[error("invalid config syntax on line {line}: {content}")]
    InvalidLine { line: usize, content: String },
    #[error("unknown config directive on line {line}: {directive}")]
    UnknownDirective { line: usize, directive: String },
    #[error("unknown config key '{0}'")]
    UnknownKey(String),
    #[error("config key duplication: '{0}'")]
    DuplicateKey(String),
    #[error("missing required config key '{0}'")]
    MissingKey(&'static str),
    #[error("invalid '{key}' value: {reason}")]
    InvalidValue { key: &'static str, reason: String },
    #[error("invalid regex '{pattern}' in {directive}: {source}")]
    InvalidRegex {
        directive: &'static str,
        pattern: String,
        source: regex::Error,
    },
    #[error(
        "invalid badness adjustment '{value}' in {directive} on line {line} (expected integer in [{}; {}])",
        -MAX_BADNESS_ADJ,
        MAX_BADNESS_ADJ
    )]
    InvalidAdjustment {
        directive: &'static str,
        value: String,
        line: usize,
    },
}

#[derive(Default)]
struct RawConfig {
    values: HashMap<String, String>,
    badness_rules: Vec<BadnessRule>,
    soft_actions: Vec<SoftActionRule>,
    check_kmsg: bool,
    debug_kmsg: bool,
}

/// Read and validate a `nohang.conf`-compatible configuration file.
pub fn parse_config_file(path: &Path, mem_total_kib: u64) -> Result<Config, ConfigError> {
    let contents = fs::read_to_string(path).map_err(|source| ConfigError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    parse_config_str(&contents, mem_total_kib)
}

/// Parse and validate configuration text given total system memory in KiB.
pub fn parse_config_str(input: &str, mem_total_kib: u64) -> Result<Config, ConfigError> {
    let raw = tokenize_config(input)?;
    build_config(raw, mem_total_kib)
}

fn tokenize_config(input: &str) -> Result<RawConfig, ConfigError> {
    let mut raw = RawConfig::default();
    let stripped = input.strip_prefix('\u{FEFF}').unwrap_or(input);

    for (index, line) in stripped.lines().enumerate() {
        let line_num = index + 1;
        if line.is_empty()
            || line.starts_with('#')
            || line.starts_with('\t')
            || line.starts_with(' ')
        {
            continue;
        }

        if line.starts_with('@') {
            parse_directive_line(line, line_num, &mut raw)?;
            continue;
        }

        let Some((raw_key, raw_val)) = line.split_once('=') else {
            return Err(ConfigError::InvalidLine {
                line: line_num,
                content: line.to_owned(),
            });
        };
        let key = raw_key.trim().to_owned();
        let value = strip_inline_comment(raw_val.trim()).trim().to_owned();
        if key.is_empty() {
            return Err(ConfigError::InvalidLine {
                line: line_num,
                content: line.to_owned(),
            });
        }
        if raw.values.insert(key.clone(), value).is_some() {
            return Err(ConfigError::DuplicateKey(key));
        }
    }

    Ok(raw)
}

fn strip_inline_comment(raw: &str) -> &str {
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    let mut prev_space = false;

    for (idx, ch) in raw.char_indices() {
        if escaped {
            escaped = false;
            prev_space = false;
            continue;
        }
        match ch {
            '\\' if !in_single => {
                escaped = true;
                prev_space = false;
            }
            '\'' if !in_double => {
                in_single = !in_single;
                prev_space = false;
            }
            '"' if !in_single => {
                in_double = !in_double;
                prev_space = false;
            }
            '#' if !in_single && !in_double && (idx == 0 || prev_space) => {
                return &raw[..idx];
            }
            c => prev_space = c.is_whitespace(),
        }
    }
    raw
}

const BADNESS_DIRECTIVES: [(&str, BadnessField); 8] = [
    ("@BADNESS_ADJ_RE_NAME", BadnessField::Name),
    ("@BADNESS_ADJ_RE_CGROUP_V1", BadnessField::CgroupV1),
    ("@BADNESS_ADJ_RE_CGROUP_V2", BadnessField::CgroupV2),
    ("@BADNESS_ADJ_RE_UID", BadnessField::Uid),
    ("@BADNESS_ADJ_RE_REALPATH", BadnessField::Realpath),
    ("@BADNESS_ADJ_RE_CWD", BadnessField::Cwd),
    ("@BADNESS_ADJ_RE_CMDLINE", BadnessField::Cmdline),
    ("@BADNESS_ADJ_RE_ENVIRON", BadnessField::Environ),
];

const SOFT_ACTION_DIRECTIVES: [(&str, SoftActionField); 3] = [
    ("@SOFT_ACTION_RE_NAME", SoftActionField::Name),
    ("@SOFT_ACTION_RE_CGROUP_V1", SoftActionField::CgroupV1),
    ("@SOFT_ACTION_RE_CGROUP_V2", SoftActionField::CgroupV2),
];

fn parse_directive_line(
    line: &str,
    line_num: usize,
    raw: &mut RawConfig,
) -> Result<(), ConfigError> {
    let trimmed = line.trim_end();
    if let Some(rest) = match_directive_prefix(trimmed, "@check_kmsg") {
        if !rest.trim().is_empty() {
            return Err(ConfigError::InvalidLine {
                line: line_num,
                content: line.to_owned(),
            });
        }
        raw.check_kmsg = true;
        return Ok(());
    }
    if let Some(rest) = match_directive_prefix(trimmed, "@debug_kmsg") {
        if !rest.trim().is_empty() {
            return Err(ConfigError::InvalidLine {
                line: line_num,
                content: line.to_owned(),
            });
        }
        raw.debug_kmsg = true;
        return Ok(());
    }

    for &(prefix, field) in &BADNESS_DIRECTIVES {
        if let Some(rest) = match_directive_prefix(trimmed, prefix) {
            let (raw_adj, raw_pattern) =
                rest.split_once(OPT_SEPARATOR)
                    .ok_or_else(|| ConfigError::InvalidLine {
                        line: line_num,
                        content: line.to_owned(),
                    })?;
            let adj_str = raw_adj.trim();
            let adjustment = adj_str
                .parse::<i32>()
                .ok()
                .filter(|val| (-MAX_BADNESS_ADJ..=MAX_BADNESS_ADJ).contains(val))
                .ok_or_else(|| ConfigError::InvalidAdjustment {
                    directive: prefix,
                    value: adj_str.to_owned(),
                    line: line_num,
                })?;
            let pattern = raw_pattern.trim().to_owned();
            if pattern.is_empty() {
                return Err(ConfigError::InvalidValue {
                    key: prefix,
                    reason: "regex pattern must not be empty".to_owned(),
                });
            }
            let regex = Regex::new(&pattern).map_err(|source| ConfigError::InvalidRegex {
                directive: prefix,
                pattern: pattern.clone(),
                source,
            })?;
            raw.badness_rules.push(BadnessRule {
                field,
                adjustment,
                raw_pattern: pattern,
                regex,
            });
            return Ok(());
        }
    }

    for &(prefix, field) in &SOFT_ACTION_DIRECTIVES {
        if let Some(rest) = match_directive_prefix(trimmed, prefix) {
            let (raw_pattern, raw_cmd) =
                rest.split_once(OPT_SEPARATOR)
                    .ok_or_else(|| ConfigError::InvalidLine {
                        line: line_num,
                        content: line.to_owned(),
                    })?;
            let pattern = raw_pattern.trim().to_owned();
            if pattern.is_empty() {
                return Err(ConfigError::InvalidValue {
                    key: prefix,
                    reason: "regex pattern must not be empty".to_owned(),
                });
            }
            let regex = Regex::new(&pattern).map_err(|source| ConfigError::InvalidRegex {
                directive: prefix,
                pattern: pattern.clone(),
                source,
            })?;
            let command = raw_cmd.trim().to_owned();
            if let Err(err) = split_command_args(&command) {
                return Err(ConfigError::InvalidValue {
                    key: prefix,
                    reason: format!("invalid command '{command}': {err}"),
                });
            }
            raw.soft_actions.push(SoftActionRule {
                field,
                raw_pattern: pattern,
                regex,
                command,
            });
            return Ok(());
        }
    }

    let directive = trimmed
        .split_ascii_whitespace()
        .next()
        .unwrap_or(trimmed)
        .to_owned();
    Err(ConfigError::UnknownDirective {
        line: line_num,
        directive,
    })
}

fn match_directive_prefix<'a>(line: &'a str, prefix: &str) -> Option<&'a str> {
    let rest = line.strip_prefix(prefix)?;
    if rest.is_empty() || rest.starts_with(char::is_whitespace) {
        Some(rest)
    } else {
        None
    }
}

fn build_config(mut raw: RawConfig, mem_total_kib: u64) -> Result<Config, ConfigError> {
    let values = &mut raw.values;

    let zram_checking_enabled = parse_bool(values, "zram_checking_enabled")?;

    let psi_checking_enabled = parse_bool(values, "psi_checking_enabled")?;
    let psi_path = PathBuf::from(require_str(values, "psi_path")?);
    if psi_checking_enabled && psi_path.as_os_str().is_empty() {
        return Err(ConfigError::InvalidValue {
            key: "psi_path",
            reason: "must not be empty when psi_checking_enabled is True".to_owned(),
        });
    }
    let psi_metric_raw = require_str(values, "psi_metrics")?;
    let psi_metric = PsiMetric::parse(&psi_metric_raw).ok_or_else(|| ConfigError::InvalidValue {
        key: "psi_metrics",
        reason: format!(
            "unsupported metric '{psi_metric_raw}' (expected one of: some_avg10, some_avg60, some_avg300, full_avg10, full_avg60, full_avg300)"
        ),
    })?;
    let psi_excess_duration_secs =
        parse_f64_range(values, "psi_excess_duration", 0.0, MAX_DURATION_SECS)?;
    let psi_post_action_delay_secs =
        parse_f64_range(values, "psi_post_action_delay", 10.0, MAX_DURATION_SECS)?;

    let fill_rate_mem_kib_s =
        parse_f64_range(values, "fill_rate_mem", 100.0, MAX_FILL_RATE_MIB_S)? * KIB_PER_MIB;
    let fill_rate_swap_kib_s =
        parse_f64_range(values, "fill_rate_swap", 100.0, MAX_FILL_RATE_MIB_S)? * KIB_PER_MIB;
    let fill_rate_zram_kib_s =
        parse_f64_range(values, "fill_rate_zram", 100.0, MAX_FILL_RATE_MIB_S)? * KIB_PER_MIB;
    let max_sleep_secs = parse_f64_range(values, "max_sleep", 0.01, MAX_DURATION_SECS)?;
    let min_sleep_secs = parse_f64_range(values, "min_sleep", 0.01, max_sleep_secs)?;

    let soft_min_mem =
        parse_mem_threshold(values, "soft_threshold_min_mem", mem_total_kib, 0.0, 50.0)?;
    let soft_min_swap = parse_swap_threshold(values, "soft_threshold_min_swap")?;
    let soft_max_zram =
        parse_mem_threshold(values, "soft_threshold_max_zram", mem_total_kib, 10.0, 90.0)?;
    let soft_max_psi = parse_f64_range(values, "soft_threshold_max_psi", 1.0, 100.0)?;

    let hard_min_mem =
        parse_mem_threshold(values, "hard_threshold_min_mem", mem_total_kib, 0.0, 50.0)?;
    let hard_min_swap = parse_swap_threshold(values, "hard_threshold_min_swap")?;
    let hard_max_zram =
        parse_mem_threshold(values, "hard_threshold_max_zram", mem_total_kib, 10.0, 90.0)?;
    let hard_max_psi = parse_f64_range(values, "hard_threshold_max_psi", 1.0, 100.0)?;

    let warn_min_mem = parse_mem_threshold(
        values,
        "warning_threshold_min_mem",
        mem_total_kib,
        0.0,
        100.0,
    )?;
    let warn_min_swap = parse_swap_threshold(values, "warning_threshold_min_swap")?;
    let warn_max_zram = parse_mem_threshold(
        values,
        "warning_threshold_max_zram",
        mem_total_kib,
        0.0,
        100.0,
    )?;
    let warn_max_psi = parse_f64_range(values, "warning_threshold_max_psi", 1.0, 100.0)?;

    if hard_min_mem.resolve_kib(mem_total_kib) > soft_min_mem.resolve_kib(mem_total_kib) {
        return Err(ConfigError::InvalidValue {
            key: "hard_threshold_min_mem",
            reason: "must be <= soft_threshold_min_mem".to_owned(),
        });
    }
    if hard_max_zram.resolve_kib(mem_total_kib) < soft_max_zram.resolve_kib(mem_total_kib) {
        return Err(ConfigError::InvalidValue {
            key: "hard_threshold_max_zram",
            reason: "must be >= soft_threshold_max_zram".to_owned(),
        });
    }
    if hard_max_psi < soft_max_psi {
        return Err(ConfigError::InvalidValue {
            key: "hard_threshold_max_psi",
            reason: "must be >= soft_threshold_max_psi".to_owned(),
        });
    }
    match (hard_min_swap, soft_min_swap) {
        (ThresholdValue::Percent(h), ThresholdValue::Percent(s)) if h > s => {
            return Err(ConfigError::InvalidValue {
                key: "hard_threshold_min_swap",
                reason: "must be <= soft_threshold_min_swap".to_owned(),
            });
        }
        (ThresholdValue::KiB(h), ThresholdValue::KiB(s)) if h > s => {
            return Err(ConfigError::InvalidValue {
                key: "hard_threshold_min_swap",
                reason: "must be <= soft_threshold_min_swap".to_owned(),
            });
        }
        _ => {}
    }

    let ignore_positive_oom_score_adj = parse_bool(values, "ignore_positive_oom_score_adj")?;

    let max_soft_exit_time_secs =
        parse_f64_range(values, "max_soft_exit_time", 0.1, MAX_DURATION_SECS)?;
    let min_badness = parse_i32_range(values, "min_badness", 1, MAX_MIN_BADNESS)?;
    let post_soft_action_delay_secs =
        parse_f64_range(values, "post_soft_action_delay", 0.1, MAX_DURATION_SECS)?;
    let post_zombie_delay_secs =
        parse_f64_range(values, "post_zombie_delay", 0.0, MAX_DURATION_SECS)?;
    let victim_cache_time_secs =
        parse_f64_range(values, "victim_cache_time", 0.0, MAX_DURATION_SECS)?;

    let print_config_at_startup = parse_bool(values, "print_config_at_startup")?;
    let print_mem_check_results = parse_bool(values, "print_mem_check_results")?;
    let min_mem_report_interval_secs =
        parse_f64_range(values, "min_mem_report_interval", 0.0, MAX_DURATION_SECS)?;
    let print_proc_table = parse_bool(values, "print_proc_table")?;
    let extra_raw = require_str(values, "extra_table_info")?;
    let extra_table_info =
        ExtraTableInfo::parse(&extra_raw).ok_or_else(|| ConfigError::InvalidValue {
            key: "extra_table_info",
            reason: format!(
                "unsupported value '{extra_raw}' (expected one of: None, cgroup_v1, cgroup_v2, realpath, cwd, cmdline, environ)"
            ),
        })?;
    let print_victim_status = parse_bool(values, "print_victim_status")?;
    let print_victim_cmdline = parse_bool(values, "print_victim_cmdline")?;
    let max_victim_ancestry_depth =
        parse_i32_range(values, "max_victim_ancestry_depth", 1, MAX_ANCESTRY_DEPTH)? as usize;
    let print_statistics = parse_bool(values, "print_statistics")?;
    let debug_psi = parse_bool(values, "debug_psi")?;
    let debug_sleep = parse_bool(values, "debug_sleep")?;

    let post_action_gui_notifications = parse_bool(values, "post_action_gui_notifications")?;
    let hide_corrective_action_type = parse_bool(values, "hide_corrective_action_type")?;
    let low_memory_warnings_enabled = parse_bool(values, "low_memory_warnings_enabled")?;
    let warning_exe = require_str(values, "warning_exe")?;
    if !warning_exe.is_empty()
        && let Err(err) = split_command_args(&warning_exe)
    {
        return Err(ConfigError::InvalidValue {
            key: "warning_exe",
            reason: format!("invalid command '{warning_exe}': {err}"),
        });
    }
    let min_post_warning_delay_secs =
        parse_f64_range(values, "min_post_warning_delay", 1.0, MAX_DURATION_SECS)?;
    let env_cache_time_secs = parse_f64_range(values, "env_cache_time", 0.0, MAX_DURATION_SECS)?;
    let post_kill_exe = require_str(values, "post_kill_exe")?;
    if !post_kill_exe.is_empty()
        && let Err(err) = split_command_args(&post_kill_exe)
    {
        return Err(ConfigError::InvalidValue {
            key: "post_kill_exe",
            reason: format!("invalid command '{post_kill_exe}': {err}"),
        });
    }
    let exe_timeout_secs = parse_f64_range(values, "exe_timeout", 0.1, MAX_DURATION_SECS)?;
    let debug_gui_notifications = parse_bool(values, "debug_gui_notifications")?;
    let debug_threading = parse_bool(values, "debug_threading")?;
    let separate_log = parse_bool(values, "separate_log")?;

    if let Some(unknown) = values.keys().min().cloned() {
        return Err(ConfigError::UnknownKey(unknown));
    }

    Ok(Config {
        kmsg: KmsgConfig {
            check_kmsg: raw.check_kmsg,
            debug_kmsg: raw.debug_kmsg,
        },
        zram: ZramConfig {
            checking_enabled: zram_checking_enabled,
        },
        psi: PsiConfig {
            checking_enabled: psi_checking_enabled,
            path: psi_path,
            metric: psi_metric,
            excess_duration_secs: psi_excess_duration_secs,
            post_action_delay_secs: psi_post_action_delay_secs,
        },
        poll: PollConfig {
            fill_rate_mem_kib_s,
            fill_rate_swap_kib_s,
            fill_rate_zram_kib_s,
            max_sleep_secs,
            min_sleep_secs,
        },
        thresholds: ThresholdsConfig {
            soft_min_mem,
            soft_min_swap,
            soft_max_zram,
            soft_max_psi,
            hard_min_mem,
            hard_min_swap,
            hard_max_zram,
            hard_max_psi,
            warn_min_mem,
            warn_min_swap,
            warn_max_zram,
            warn_max_psi,
        },
        scoring: ScoringConfig {
            ignore_positive_oom_score_adj,
            rules: raw.badness_rules,
        },
        action: ActionConfig {
            max_soft_exit_time_secs,
            min_badness,
            post_soft_action_delay_secs,
            post_zombie_delay_secs,
            victim_cache_time_secs,
            soft_actions: raw.soft_actions,
            post_kill_exe,
            exe_timeout_secs,
        },
        notify: NotifyConfig {
            post_action_gui_notifications,
            hide_corrective_action_type,
            low_memory_warnings_enabled,
            warning_exe,
            min_post_warning_delay_secs,
            env_cache_time_secs,
            debug_gui_notifications,
        },
        verbosity: VerbosityConfig {
            print_config_at_startup,
            print_mem_check_results,
            min_mem_report_interval_secs,
            print_proc_table,
            extra_table_info,
            print_victim_status,
            print_victim_cmdline,
            max_victim_ancestry_depth,
            print_statistics,
            debug_psi,
            debug_sleep,
        },
        deferred: DeferredConfig {
            debug_threading,
            separate_log,
        },
    })
}

fn require_str(
    values: &mut HashMap<String, String>,
    key: &'static str,
) -> Result<String, ConfigError> {
    values.remove(key).ok_or(ConfigError::MissingKey(key))
}

fn parse_bool(
    values: &mut HashMap<String, String>,
    key: &'static str,
) -> Result<bool, ConfigError> {
    match require_str(values, key)?.as_str() {
        "True" => Ok(true),
        "False" => Ok(false),
        other => Err(ConfigError::InvalidValue {
            key,
            reason: format!("expected 'True' or 'False', got '{other}'"),
        }),
    }
}

fn normalize_zero(value: f64) -> f64 {
    if value == 0.0 { 0.0 } else { value }
}

fn parse_f64_range(
    values: &mut HashMap<String, String>,
    key: &'static str,
    min_val: f64,
    max_val: f64,
) -> Result<f64, ConfigError> {
    let raw = require_str(values, key)?;
    let val = raw.parse::<f64>().map_err(|_| ConfigError::InvalidValue {
        key,
        reason: format!("expected float, got '{raw}'"),
    })?;
    if !val.is_finite() {
        return Err(ConfigError::InvalidValue {
            key,
            reason: "value must be finite".to_owned(),
        });
    }
    if val < min_val || val > max_val {
        return Err(ConfigError::InvalidValue {
            key,
            reason: format!("'{raw}' must be in [{min_val}; {max_val}]"),
        });
    }
    Ok(normalize_zero(val))
}

fn parse_i32_range(
    values: &mut HashMap<String, String>,
    key: &'static str,
    min_val: i32,
    max_val: i32,
) -> Result<i32, ConfigError> {
    let raw = require_str(values, key)?;
    let val = raw.parse::<i32>().map_err(|_| ConfigError::InvalidValue {
        key,
        reason: format!("expected integer, got '{raw}'"),
    })?;
    if val < min_val || val > max_val {
        return Err(ConfigError::InvalidValue {
            key,
            reason: format!("{val} must be in [{min_val}; {max_val}]"),
        });
    }
    Ok(val)
}

fn parse_threshold_token(raw: &str, key: &'static str) -> Result<ThresholdValue, ConfigError> {
    if let Some(prefix) = raw.strip_suffix('%') {
        let num = parse_finite_unit(prefix.trim(), key)?;
        return Ok(ThresholdValue::Percent(num));
    }
    if let Some(prefix) = raw.strip_suffix('M') {
        let mib = parse_finite_unit(prefix.trim(), key)?;
        if !(0.0..=MAX_THRESHOLD_MIB).contains(&mib) {
            return Err(ConfigError::InvalidValue {
                key,
                reason: format!("MiB threshold must be in [0; {MAX_THRESHOLD_MIB}], got '{raw}'"),
            });
        }
        // Store MiB thresholds in KiB directly (fixing upstream nohang MiB-vs-KiB bug).
        let kib = (mib * KIB_PER_MIB).round() as u64;
        return Ok(ThresholdValue::KiB(kib));
    }
    Err(ConfigError::InvalidValue {
        key,
        reason: format!("threshold must end with '%' or 'M', got '{raw}'"),
    })
}

fn parse_finite_unit(raw: &str, key: &'static str) -> Result<f64, ConfigError> {
    let parsed = raw.parse::<f64>().map_err(|_| ConfigError::InvalidValue {
        key,
        reason: format!("invalid number '{raw}'"),
    })?;
    if !parsed.is_finite() {
        return Err(ConfigError::InvalidValue {
            key,
            reason: "value must be finite".to_owned(),
        });
    }
    Ok(normalize_zero(parsed))
}

fn parse_mem_threshold(
    values: &mut HashMap<String, String>,
    key: &'static str,
    mem_total_kib: u64,
    min_pct: f64,
    max_pct: f64,
) -> Result<ThresholdValue, ConfigError> {
    let raw = require_str(values, key)?;
    let threshold = parse_threshold_token(&raw, key)?;
    let pct = match threshold {
        ThresholdValue::Percent(pct) => pct,
        ThresholdValue::KiB(kib) => {
            if mem_total_kib == 0 {
                return Err(ConfigError::InvalidValue {
                    key,
                    reason: "cannot validate MiB threshold when MemTotal is 0".to_owned(),
                });
            }
            (kib as f64 / mem_total_kib as f64) * 100.0
        }
    };
    if pct < min_pct || pct > max_pct {
        return Err(ConfigError::InvalidValue {
            key,
            reason: format!("'{raw}' must be in [{min_pct}; {max_pct}]%"),
        });
    }
    Ok(threshold)
}

fn parse_swap_threshold(
    values: &mut HashMap<String, String>,
    key: &'static str,
) -> Result<ThresholdValue, ConfigError> {
    let raw = require_str(values, key)?;
    let threshold = parse_threshold_token(&raw, key)?;
    if let ThresholdValue::Percent(pct) = threshold
        && !(0.0..=100.0).contains(&pct)
    {
        return Err(ConfigError::InvalidValue {
            key,
            reason: format!("'{raw}' must be in [0; 100]%"),
        });
    }
    Ok(threshold)
}
