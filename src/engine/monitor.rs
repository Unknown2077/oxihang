use std::time::{Duration, Instant};

use crate::config::Config;
use crate::sys::meminfo::{MemorySnapshot, kib_to_mib, pct_of};
use crate::sys::psi::PsiSnapshot;

/// Escalation level produced by memory, zram, and PSI threshold checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum TriggerLevel {
    None,
    Warn,
    Soft,
    Hard,
}

/// Output of evaluating system memory pressure against configured thresholds.
#[derive(Debug, Clone)]
pub struct Evaluation {
    pub level: TriggerLevel,
    pub reasons: Vec<String>,
    pub mem: MemorySnapshot,
    pub zram_used_kib: u64,
    pub psi_value: Option<f64>,
    pub psi_debug_lines: Vec<String>,
}

/// Mutable state tracking PSI exceedance duration and post-action cooldowns.
#[derive(Debug, Clone)]
pub struct MonitorState {
    psi_soft_exceeded_secs: Option<f64>,
    psi_hard_exceeded_secs: Option<f64>,
    last_psi_sample: Instant,
    last_action_at: Option<Instant>,
}

impl MonitorState {
    /// Initialize monitor state at `now` with no prior corrective actions recorded.
    pub fn new(now: Instant) -> Self {
        Self {
            psi_soft_exceeded_secs: None,
            psi_hard_exceeded_secs: None,
            last_psi_sample: now,
            last_action_at: None,
        }
    }

    /// Initialize monitor state with an explicit `last_action_at` timestamp (useful in tests).
    pub fn with_last_action(now: Instant, last_action_at: Instant) -> Self {
        Self {
            psi_soft_exceeded_secs: None,
            psi_hard_exceeded_secs: None,
            last_psi_sample: now,
            last_action_at: Some(last_action_at),
        }
    }

    /// Record that a corrective action occurred at `now`.
    pub fn record_action(&mut self, now: Instant) {
        self.last_action_at = Some(now);
        self.psi_soft_exceeded_secs = None;
        self.psi_hard_exceeded_secs = None;
    }

    /// Update `last_action_at` if an external event (e.g. `/dev/kmsg`) occurred more recently.
    pub fn sync_external_action(&mut self, action_at: Instant) {
        if self.last_action_at.is_none_or(|prev| action_at > prev) {
            self.last_action_at = Some(action_at);
            self.psi_soft_exceeded_secs = None;
            self.psi_hard_exceeded_secs = None;
        }
    }

    /// Current sustained soft PSI duration in seconds, if active.
    pub fn psi_soft_duration_secs(&self) -> Option<f64> {
        self.psi_soft_exceeded_secs
    }

    /// Current sustained hard PSI duration in seconds, if active.
    pub fn psi_hard_duration_secs(&self) -> Option<f64> {
        self.psi_hard_exceeded_secs
    }

    /// Evaluate RAM, swap, zram, and PSI against configured thresholds at timestamp `now`.
    pub fn evaluate(
        &mut self,
        now: Instant,
        config: &Config,
        mem: MemorySnapshot,
        zram_used_kib: u64,
        psi: Option<PsiSnapshot>,
        psi_active: bool,
    ) -> Evaluation {
        let mut reasons = Vec::new();
        let mut psi_debug_lines = Vec::new();

        let (mem_level, mem_reason) = evaluate_mem_swap(config, &mem);
        if mem_level >= TriggerLevel::Soft
            && let Some(reason) = mem_reason
        {
            reasons.push(reason);
        }

        let zram_level = if config.zram.checking_enabled {
            let (lvl, zram_reason) = evaluate_zram(config, &mem, zram_used_kib);
            if lvl >= TriggerLevel::Soft
                && let Some(reason) = zram_reason
            {
                reasons.push(reason);
            }
            lvl
        } else {
            TriggerLevel::None
        };

        let mut psi_value: Option<f64> = None;
        let psi_level = if psi_active && mem.swap_total_kib > 0 {
            let (lvl, val, psi_reason) =
                self.evaluate_psi(now, config, &mem, psi, &mut psi_debug_lines);
            psi_value = val;
            if lvl >= TriggerLevel::Soft
                && let Some(reason) = psi_reason
            {
                reasons.push(reason);
            }
            lvl
        } else {
            self.psi_soft_exceeded_secs = None;
            self.psi_hard_exceeded_secs = None;
            self.last_psi_sample = now;
            TriggerLevel::None
        };

        let level = mem_level.max(zram_level).max(psi_level);

        Evaluation {
            level,
            reasons,
            mem,
            zram_used_kib,
            psi_value,
            psi_debug_lines,
        }
    }

    fn evaluate_psi(
        &mut self,
        now: Instant,
        config: &Config,
        mem: &MemorySnapshot,
        psi: Option<PsiSnapshot>,
        debug_lines: &mut Vec<String>,
    ) -> (TriggerLevel, Option<f64>, Option<String>) {
        let avail_kib = mem.effective_available_kib();
        let total_kib = mem.mem_total_kib;
        let hard_min_mem = config.thresholds.hard_min_mem.resolve_kib(total_kib);
        let soft_min_mem = config.thresholds.soft_min_mem.resolve_kib(total_kib);
        let warn_min_mem = config.thresholds.warn_min_mem.resolve_kib(total_kib);

        let hard_avail_exceeded = avail_kib <= hard_min_mem;
        let soft_avail_exceeded = avail_kib <= soft_min_mem;
        let warn_avail_exceeded = avail_kib <= warn_min_mem;

        if !(hard_avail_exceeded || soft_avail_exceeded || warn_avail_exceeded) {
            self.psi_hard_exceeded_secs = None;
            self.psi_soft_exceeded_secs = None;
            self.last_psi_sample = now;
            if config.verbosity.debug_psi {
                debug_lines.push(
                    "Do not measure PSI: no available memory threshold is exceeded".to_owned(),
                );
            }
            return (TriggerLevel::None, None, None);
        }

        let delta_secs = now
            .saturating_duration_since(self.last_psi_sample)
            .as_secs_f64();
        self.last_psi_sample = now;

        let Some(psi_snap) = psi else {
            self.psi_hard_exceeded_secs = None;
            self.psi_soft_exceeded_secs = None;
            return (TriggerLevel::None, None, None);
        };

        let psi_val = psi_snap.value(config.psi.metric);
        let post_action_elapsed = self
            .last_action_at
            .map(|ts| now.saturating_duration_since(ts).as_secs_f64());
        let post_action_ready =
            post_action_elapsed.is_none_or(|elapsed| elapsed >= config.psi.post_action_delay_secs);

        let hard_psi_exceeded = psi_val >= config.thresholds.hard_max_psi;
        if hard_psi_exceeded && hard_avail_exceeded {
            self.psi_hard_exceeded_secs = Some(match self.psi_hard_exceeded_secs {
                Some(prev) => prev + delta_secs,
                None => 0.0,
            });
        } else {
            self.psi_hard_exceeded_secs = None;
        }

        let soft_psi_exceeded = psi_val >= config.thresholds.soft_max_psi;
        if soft_psi_exceeded && soft_avail_exceeded {
            self.psi_soft_exceeded_secs = Some(match self.psi_soft_exceeded_secs {
                Some(prev) => prev + delta_secs,
                None => 0.0,
            });
        } else {
            self.psi_soft_exceeded_secs = None;
        }

        if config.verbosity.debug_psi {
            debug_lines.push(format!(
                "PSI {} value in {}: {psi_val}",
                config.psi.metric,
                config.psi.path.display()
            ));
            let delay_desc = match post_action_elapsed {
                Some(elapsed) => format!("{elapsed:.1}s"),
                None => "none".to_owned(),
            };
            debug_lines.push(format!(
                "psi_post_action_delay_timer: {delay_desc}, ready: {post_action_ready}"
            ));
            debug_lines.push(format!(
                "hard_avail_exceeded: {hard_avail_exceeded}, hard_psi_exceeded: {hard_psi_exceeded}, duration: {:.1}s",
                self.psi_hard_exceeded_secs.unwrap_or(0.0)
            ));
            debug_lines.push(format!(
                "soft_avail_exceeded: {soft_avail_exceeded}, soft_psi_exceeded: {soft_psi_exceeded}, duration: {:.1}s",
                self.psi_soft_exceeded_secs.unwrap_or(0.0)
            ));
        }

        if let Some(duration) = self.psi_hard_exceeded_secs
            && duration >= config.psi.excess_duration_secs
            && post_action_ready
        {
            let reason = format!(
                "Memory status requires corrective action:\n  \
                 MemAvailable [{} MiB, {:.1} %] <= hard_threshold_min_mem [{} MiB, {:.1} %]\n  \
                 PSI {} ({psi_val}) >= hard_threshold_max_psi ({}) for {duration:.1}s (>= {}s)",
                kib_to_mib(avail_kib),
                pct_of(avail_kib, total_kib),
                kib_to_mib(hard_min_mem),
                pct_of(hard_min_mem, total_kib),
                config.psi.metric,
                config.thresholds.hard_max_psi,
                config.psi.excess_duration_secs,
            );
            return (TriggerLevel::Hard, Some(psi_val), Some(reason));
        }

        if let Some(duration) = self.psi_soft_exceeded_secs
            && duration >= config.psi.excess_duration_secs
            && post_action_ready
        {
            let reason = format!(
                "Memory status requires corrective action:\n  \
                 MemAvailable [{} MiB, {:.1} %] <= soft_threshold_min_mem [{} MiB, {:.1} %]\n  \
                 PSI {} ({psi_val}) >= soft_threshold_max_psi ({}) for {duration:.1}s (>= {}s)",
                kib_to_mib(avail_kib),
                pct_of(avail_kib, total_kib),
                kib_to_mib(soft_min_mem),
                pct_of(soft_min_mem, total_kib),
                config.psi.metric,
                config.thresholds.soft_max_psi,
                config.psi.excess_duration_secs,
            );
            return (TriggerLevel::Soft, Some(psi_val), Some(reason));
        }

        if psi_val >= config.thresholds.warn_max_psi && warn_avail_exceeded {
            return (TriggerLevel::Warn, Some(psi_val), None);
        }

        (TriggerLevel::None, Some(psi_val), None)
    }
}

fn evaluate_mem_swap(config: &Config, mem: &MemorySnapshot) -> (TriggerLevel, Option<String>) {
    let avail_kib = mem.effective_available_kib();
    let total_kib = mem.mem_total_kib;
    let swap_total_kib = mem.swap_total_kib;
    let swap_free_kib = mem.swap_free_kib;

    let hard_mem = config.thresholds.hard_min_mem.resolve_kib(total_kib);
    let hard_swap = config.thresholds.hard_min_swap.resolve_kib(swap_total_kib);
    if avail_kib <= hard_mem && swap_free_kib <= hard_swap {
        let reason = format!(
            "Memory status requires corrective action:\n  \
             MemAvailable [{} MiB, {:.1} %] <= hard_threshold_min_mem [{} MiB, {:.1} %]\n  \
             SwapFree [{} MiB, {}] <= hard_threshold_min_swap [{} MiB, {}]",
            kib_to_mib(avail_kib),
            pct_of(avail_kib, total_kib),
            kib_to_mib(hard_mem),
            pct_of(hard_mem, total_kib),
            kib_to_mib(swap_free_kib),
            format_swap_pct(swap_free_kib, swap_total_kib),
            kib_to_mib(hard_swap),
            format_swap_pct(hard_swap, swap_total_kib),
        );
        return (TriggerLevel::Hard, Some(reason));
    }

    let soft_mem = config.thresholds.soft_min_mem.resolve_kib(total_kib);
    let soft_swap = config.thresholds.soft_min_swap.resolve_kib(swap_total_kib);
    if avail_kib <= soft_mem && swap_free_kib <= soft_swap {
        let reason = format!(
            "Memory status requires corrective action:\n  \
             MemAvailable [{} MiB, {:.1} %] <= soft_threshold_min_mem [{} MiB, {:.1} %]\n  \
             SwapFree [{} MiB, {}] <= soft_threshold_min_swap [{} MiB, {}]",
            kib_to_mib(avail_kib),
            pct_of(avail_kib, total_kib),
            kib_to_mib(soft_mem),
            pct_of(soft_mem, total_kib),
            kib_to_mib(swap_free_kib),
            format_swap_pct(swap_free_kib, swap_total_kib),
            kib_to_mib(soft_swap),
            format_swap_pct(soft_swap, swap_total_kib),
        );
        return (TriggerLevel::Soft, Some(reason));
    }

    let warn_mem = config.thresholds.warn_min_mem.resolve_kib(total_kib);
    let warn_swap = config.thresholds.warn_min_swap.resolve_kib(swap_total_kib);
    if avail_kib <= warn_mem && swap_free_kib <= warn_swap {
        return (TriggerLevel::Warn, None);
    }

    (TriggerLevel::None, None)
}

fn evaluate_zram(
    config: &Config,
    mem: &MemorySnapshot,
    zram_used_kib: u64,
) -> (TriggerLevel, Option<String>) {
    let avail_kib = mem.effective_available_kib();
    let total_kib = mem.mem_total_kib;

    let hard_mem = config.thresholds.hard_min_mem.resolve_kib(total_kib);
    let hard_zram = config.thresholds.hard_max_zram.resolve_kib(total_kib);
    if zram_used_kib >= hard_zram && avail_kib <= hard_mem {
        let reason = format!(
            "Memory status requires corrective action:\n  \
             MemAvailable [{} MiB, {:.1} %] <= hard_threshold_min_mem [{} MiB, {:.1} %]\n  \
             MemUsedZram [{} MiB, {:.1} %] >= hard_threshold_max_zram [{} MiB, {:.1} %]",
            kib_to_mib(avail_kib),
            pct_of(avail_kib, total_kib),
            kib_to_mib(hard_mem),
            pct_of(hard_mem, total_kib),
            kib_to_mib(zram_used_kib),
            pct_of(zram_used_kib, total_kib),
            kib_to_mib(hard_zram),
            pct_of(hard_zram, total_kib),
        );
        return (TriggerLevel::Hard, Some(reason));
    }

    let soft_mem = config.thresholds.soft_min_mem.resolve_kib(total_kib);
    let soft_zram = config.thresholds.soft_max_zram.resolve_kib(total_kib);
    if zram_used_kib >= soft_zram && avail_kib <= soft_mem {
        let reason = format!(
            "Memory status requires corrective action:\n  \
             MemAvailable [{} MiB, {:.1} %] <= soft_threshold_min_mem [{} MiB, {:.1} %]\n  \
             MemUsedZram [{} MiB, {:.1} %] >= soft_threshold_max_zram [{} MiB, {:.1} %]",
            kib_to_mib(avail_kib),
            pct_of(avail_kib, total_kib),
            kib_to_mib(soft_mem),
            pct_of(soft_mem, total_kib),
            kib_to_mib(zram_used_kib),
            pct_of(zram_used_kib, total_kib),
            kib_to_mib(soft_zram),
            pct_of(soft_zram, total_kib),
        );
        return (TriggerLevel::Soft, Some(reason));
    }

    let warn_mem = config.thresholds.warn_min_mem.resolve_kib(total_kib);
    let warn_zram = config.thresholds.warn_max_zram.resolve_kib(total_kib);
    if zram_used_kib >= warn_zram && avail_kib <= warn_mem {
        return (TriggerLevel::Warn, None);
    }

    (TriggerLevel::None, None)
}

/// Return `true` when PSI sampling can affect threshold evaluation for `mem`.
pub fn should_sample_psi(config: &Config, mem: &MemorySnapshot) -> bool {
    if mem.swap_total_kib == 0 {
        return false;
    }
    let avail_kib = mem.effective_available_kib();
    let total_kib = mem.mem_total_kib;
    let hard_min_mem = config.thresholds.hard_min_mem.resolve_kib(total_kib);
    let soft_min_mem = config.thresholds.soft_min_mem.resolve_kib(total_kib);
    let warn_min_mem = config.thresholds.warn_min_mem.resolve_kib(total_kib);
    avail_kib <= hard_min_mem || avail_kib <= soft_min_mem || avail_kib <= warn_min_mem
}

/// Compute adaptive sleep duration based on headroom and configured fill rates.
pub fn compute_sleep_duration(
    config: &Config,
    mem: &MemorySnapshot,
    zram_used_kib: u64,
) -> Duration {
    let min_sleep = config.poll.min_sleep_secs;
    let max_sleep = config.poll.max_sleep_secs;
    if min_sleep >= max_sleep {
        return Duration::from_secs_f64(min_sleep);
    }

    let total_kib = mem.mem_total_kib;
    let avail_kib = mem.effective_available_kib();
    let soft_mem = config.thresholds.soft_min_mem.resolve_kib(total_kib);
    let hard_mem = config.thresholds.hard_min_mem.resolve_kib(total_kib);
    let mem_floor = soft_mem.max(hard_mem);
    let mem_point = avail_kib.saturating_sub(mem_floor) as f64;

    let soft_swap = config
        .thresholds
        .soft_min_swap
        .resolve_kib(mem.swap_total_kib);
    let hard_swap = config
        .thresholds
        .hard_min_swap
        .resolve_kib(mem.swap_total_kib);
    let swap_floor = soft_swap.max(hard_swap);
    let swap_point = mem.swap_free_kib.saturating_sub(swap_floor) as f64;

    let t_mem = mem_point / config.poll.fill_rate_mem_kib_s;
    let t_swap = swap_point / config.poll.fill_rate_swap_kib_s;
    let t_mem_swap = t_mem + t_swap;

    let sleep_secs = if config.zram.checking_enabled {
        let soft_zram = config.thresholds.soft_max_zram.resolve_kib(total_kib);
        let hard_zram = config.thresholds.hard_max_zram.resolve_kib(total_kib);
        let zram_cap = soft_zram.min(hard_zram);
        let zram_headroom = zram_cap.saturating_sub(zram_used_kib) as f64;
        let t_zram = zram_headroom / config.poll.fill_rate_zram_kib_s;
        t_mem_swap.min(t_mem + t_zram)
    } else {
        t_mem_swap
    };

    Duration::from_secs_f64(sleep_secs.clamp(min_sleep, max_sleep))
}

fn format_swap_pct(part: u64, total: u64) -> String {
    if total == 0 {
        "-".to_owned()
    } else {
        format!("{:.1} %", pct_of(part, total))
    }
}
