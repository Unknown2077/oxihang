use std::fmt;
use std::path::PathBuf;

use regex::Regex;

use crate::config::parser::ConfigError;
use crate::sys::meminfo::kib_to_mib;
use crate::sys::psi::PsiMetric;

/// Memory or swap threshold expressed as a percentage or an absolute KiB quantity.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum ThresholdValue {
    Percent(f64),
    KiB(u64),
}

impl ThresholdValue {
    /// Resolve this threshold into KiB given `total_kib`.
    pub fn resolve_kib(self, total_kib: u64) -> u64 {
        match self {
            Self::Percent(pct) => ((pct / 100.0) * (total_kib as f64)).round() as u64,
            Self::KiB(kib) => kib,
        }
    }

    /// Resolve this threshold as a percentage of `total_kib`, if `total_kib > 0` or already `%`.
    pub fn resolve_percent(self, total_kib: u64) -> Option<f64> {
        match self {
            Self::Percent(pct) => Some(pct),
            Self::KiB(kib) => {
                if total_kib == 0 {
                    None
                } else {
                    Some((kib as f64 / total_kib as f64) * 100.0)
                }
            }
        }
    }
}

pub(crate) fn format_kib_size(kib: u64) -> String {
    let mib = kib_to_mib(kib);
    if kib > 0 && mib == 0 {
        format!("{kib} KiB")
    } else {
        format!("{mib} MiB")
    }
}

pub(crate) fn format_percent(pct: f64) -> String {
    if (pct * 10.0 - (pct * 10.0).round()).abs() < 1e-9 {
        format!("{pct:.1} %")
    } else {
        format!("{pct} %")
    }
}

impl fmt::Display for ThresholdValue {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Percent(pct) => formatter.write_str(&format_percent(*pct)),
            Self::KiB(kib) => formatter.write_str(&format_kib_size(*kib)),
        }
    }
}

/// Optional extra column shown in `--tasks` and `print_proc_table` output.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExtraTableInfo {
    None,
    CgroupV1,
    CgroupV2,
    Realpath,
    Cwd,
    Cmdline,
    Environ,
}

impl ExtraTableInfo {
    /// Parse `extra_table_info` string matching `nohang.conf`.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "None" => Some(Self::None),
            "cgroup_v1" => Some(Self::CgroupV1),
            "cgroup_v2" => Some(Self::CgroupV2),
            "realpath" => Some(Self::Realpath),
            "cwd" => Some(Self::Cwd),
            "cmdline" => Some(Self::Cmdline),
            "environ" => Some(Self::Environ),
            _ => None,
        }
    }

    /// Canonical string representation.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "None",
            Self::CgroupV1 => "cgroup_v1",
            Self::CgroupV2 => "cgroup_v2",
            Self::Realpath => "realpath",
            Self::Cwd => "cwd",
            Self::Cmdline => "cmdline",
            Self::Environ => "environ",
        }
    }

    /// Column header label for `--tasks`.
    pub fn column_header(self) -> &'static str {
        match self {
            Self::None => "",
            Self::CgroupV1 => "CGroup_v1",
            Self::CgroupV2 => "CGroup_v2",
            Self::Realpath => "realpath",
            Self::Cwd => "cwd",
            Self::Cmdline => "cmdline",
            Self::Environ => "environ",
        }
    }
}

/// Process property targeted by a `@BADNESS_ADJ_RE_*` directive.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BadnessField {
    Name,
    CgroupV1,
    CgroupV2,
    Uid,
    Realpath,
    Cwd,
    Cmdline,
    Environ,
}

/// Compiled regex rule that adjusts a process's badness score.
#[derive(Debug, Clone)]
pub struct BadnessRule {
    pub field: BadnessField,
    pub adjustment: i32,
    pub raw_pattern: String,
    pub regex: Regex,
}

/// Process property targeted by a `@SOFT_ACTION_RE_*` directive.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SoftActionField {
    Name,
    CgroupV1,
    CgroupV2,
}

impl SoftActionField {
    /// Human-readable field label.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Name => "name",
            Self::CgroupV1 => "cgroup_v1",
            Self::CgroupV2 => "cgroup_v2",
        }
    }
}

/// Custom soft corrective action rule (`@SOFT_ACTION_RE_*`).
#[derive(Debug, Clone)]
pub struct SoftActionRule {
    pub field: SoftActionField,
    pub raw_pattern: String,
    pub regex: Regex,
    pub command: String,
}

/// Zram monitoring configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ZramConfig {
    pub checking_enabled: bool,
}

/// PSI (Pressure Stall Information) configuration.
#[derive(Debug, Clone, PartialEq)]
pub struct PsiConfig {
    pub checking_enabled: bool,
    pub path: PathBuf,
    pub metric: PsiMetric,
    pub excess_duration_secs: f64,
    pub post_action_delay_secs: f64,
}

/// Adaptive polling interval configuration.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct PollConfig {
    pub fill_rate_mem_kib_s: f64,
    pub fill_rate_swap_kib_s: f64,
    pub fill_rate_zram_kib_s: f64,
    pub max_sleep_secs: f64,
    pub min_sleep_secs: f64,
}

/// Memory, swap, zram, and PSI threshold configuration across Warn, Soft, and Hard tiers.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ThresholdsConfig {
    pub soft_min_mem: ThresholdValue,
    pub soft_min_swap: ThresholdValue,
    pub soft_max_zram: ThresholdValue,
    pub soft_max_psi: f64,
    pub hard_min_mem: ThresholdValue,
    pub hard_min_swap: ThresholdValue,
    pub hard_max_zram: ThresholdValue,
    pub hard_max_psi: f64,
    pub warn_min_mem: ThresholdValue,
    pub warn_min_swap: ThresholdValue,
    pub warn_max_zram: ThresholdValue,
    pub warn_max_psi: f64,
}

/// Process scoring configuration.
#[derive(Debug, Clone)]
pub struct ScoringConfig {
    pub ignore_positive_oom_score_adj: bool,
    pub rules: Vec<BadnessRule>,
}

/// Corrective action timing, filtering, and custom command configuration.
#[derive(Debug, Clone)]
pub struct ActionConfig {
    pub max_soft_exit_time_secs: f64,
    pub min_badness: i32,
    pub post_soft_action_delay_secs: f64,
    pub post_zombie_delay_secs: f64,
    pub victim_cache_time_secs: f64,
    pub soft_actions: Vec<SoftActionRule>,
    pub post_kill_exe: String,
    pub exe_timeout_secs: f64,
}

/// Notifications and low-memory warnings configuration.
#[derive(Debug, Clone, PartialEq)]
pub struct NotifyConfig {
    pub post_action_gui_notifications: bool,
    pub hide_corrective_action_type: bool,
    pub low_memory_warnings_enabled: bool,
    pub warning_exe: String,
    pub min_post_warning_delay_secs: f64,
    pub env_cache_time_secs: f64,
    pub debug_gui_notifications: bool,
}

/// Logging and diagnostic verbosity configuration.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct VerbosityConfig {
    pub print_config_at_startup: bool,
    pub print_mem_check_results: bool,
    pub min_mem_report_interval_secs: f64,
    pub print_proc_table: bool,
    pub extra_table_info: ExtraTableInfo,
    pub print_victim_status: bool,
    pub print_victim_cmdline: bool,
    pub max_victim_ancestry_depth: usize,
    pub print_statistics: bool,
    pub debug_psi: bool,
    pub debug_sleep: bool,
}

/// Kernel OOM message watcher (`/dev/kmsg`) configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KmsgConfig {
    pub check_kmsg: bool,
    pub debug_kmsg: bool,
}

/// Remaining optional flags parsed for `nohang.conf` compatibility.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeferredConfig {
    pub debug_threading: bool,
    pub separate_log: bool,
}

impl DeferredConfig {
    /// Return names of any unimplemented `nohang` compatibility flags currently enabled.
    pub fn enabled_notices(&self) -> Vec<&'static str> {
        let mut notices = Vec::new();
        if self.debug_threading {
            notices.push("debug_threading");
        }
        if self.separate_log {
            notices.push("separate_log");
        }
        notices
    }
}

/// Complete validated configuration for `oxihang`.
#[derive(Debug, Clone)]
pub struct Config {
    pub kmsg: KmsgConfig,
    pub zram: ZramConfig,
    pub psi: PsiConfig,
    pub poll: PollConfig,
    pub thresholds: ThresholdsConfig,
    pub scoring: ScoringConfig,
    pub action: ActionConfig,
    pub notify: NotifyConfig,
    pub verbosity: VerbosityConfig,
    pub deferred: DeferredConfig,
}

fn format_threshold_pair(a_kib: u64, b_kib: u64) -> (String, String) {
    let a_mib = kib_to_mib(a_kib);
    let b_mib = kib_to_mib(b_kib);
    if a_mib == b_mib {
        (format!("{a_kib} KiB"), format!("{b_kib} KiB"))
    } else {
        (format!("{a_mib} MiB"), format!("{b_mib} MiB"))
    }
}

impl Config {
    /// Enforce `hard_threshold_min_swap <= soft_threshold_min_swap` when host `swap_total_kib > 0`.
    pub fn validate_swap_thresholds(&self, swap_total_kib: u64) -> Result<(), ConfigError> {
        if swap_total_kib == 0 {
            return Ok(());
        }
        let hard_kib = self.thresholds.hard_min_swap.resolve_kib(swap_total_kib);
        let soft_kib = self.thresholds.soft_min_swap.resolve_kib(swap_total_kib);
        if hard_kib > soft_kib {
            let (hard_str, soft_str) = format_threshold_pair(hard_kib, soft_kib);
            return Err(ConfigError::InvalidValue {
                key: "hard_threshold_min_swap",
                reason: format!(
                    "resolved {hard_str} must be <= soft_threshold_min_swap ({soft_str} for {} MiB swap)",
                    kib_to_mib(swap_total_kib),
                ),
            });
        }
        Ok(())
    }

    /// Collect non-fatal configuration warnings (inverted warn/soft tiers, swapless PSI, ignored flags).
    pub fn validation_warnings(&self, mem_total_kib: u64, swap_total_kib: u64) -> Vec<String> {
        let mut warnings = Vec::new();

        let ignored = self.deferred.enabled_notices();
        if !ignored.is_empty() {
            warnings.push(format!(
                "Unsupported nohang compatibility option(s) enabled and ignored: {}",
                ignored.join(", ")
            ));
        }

        if self.psi.checking_enabled && swap_total_kib == 0 {
            warnings.push(
                "psi_checking_enabled is True, but SwapTotal is 0 (PSI triggers require swap)"
                    .to_owned(),
            );
        }

        if self.notify.low_memory_warnings_enabled {
            let warn_mem = self.thresholds.warn_min_mem.resolve_kib(mem_total_kib);
            let soft_mem = self.thresholds.soft_min_mem.resolve_kib(mem_total_kib);
            if warn_mem < soft_mem {
                let (warn_str, soft_str) = format_threshold_pair(warn_mem, soft_mem);
                warnings.push(format!(
                    "warning_threshold_min_mem ({warn_str}) is below soft_threshold_min_mem ({soft_str})"
                ));
            }

            let warn_zram = self.thresholds.warn_max_zram.resolve_kib(mem_total_kib);
            let soft_zram = self.thresholds.soft_max_zram.resolve_kib(mem_total_kib);
            if warn_zram > soft_zram {
                let (warn_str, soft_str) = format_threshold_pair(warn_zram, soft_zram);
                warnings.push(format!(
                    "warning_threshold_max_zram ({warn_str}) exceeds soft_threshold_max_zram ({soft_str})"
                ));
            }

            if self.thresholds.warn_max_psi > self.thresholds.soft_max_psi {
                warnings.push(format!(
                    "warning_threshold_max_psi ({}) exceeds soft_threshold_max_psi ({})",
                    self.thresholds.warn_max_psi, self.thresholds.soft_max_psi
                ));
            }

            if swap_total_kib > 0 {
                let warn_swap = self.thresholds.warn_min_swap.resolve_kib(swap_total_kib);
                let soft_swap = self.thresholds.soft_min_swap.resolve_kib(swap_total_kib);
                if warn_swap < soft_swap {
                    let (warn_str, soft_str) = format_threshold_pair(warn_swap, soft_swap);
                    warnings.push(format!(
                        "warning_threshold_min_swap ({warn_str}) is below soft_threshold_min_swap ({soft_str})"
                    ));
                }
            } else {
                match (self.thresholds.warn_min_swap, self.thresholds.soft_min_swap) {
                    (ThresholdValue::Percent(w), ThresholdValue::Percent(s)) if w < s => {
                        warnings.push(format!(
                            "warning_threshold_min_swap ({w}%) is below soft_threshold_min_swap ({s}%)"
                        ));
                    }
                    (ThresholdValue::KiB(w), ThresholdValue::KiB(s)) if w < s => {
                        let (warn_str, soft_str) = format_threshold_pair(w, s);
                        warnings.push(format!(
                            "warning_threshold_min_swap ({warn_str}) is below soft_threshold_min_swap ({soft_str})"
                        ));
                    }
                    _ => {}
                }
            }
        }

        warnings
    }
}
