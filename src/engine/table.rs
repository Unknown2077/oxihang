use std::fmt::Write as _;
use std::io;

use crate::config::{ExtraTableInfo, ScoringConfig};
use crate::engine::scorer::{ScoredProcess, score_process_with_extra};
use crate::logging::sanitize_terminal_text;
use crate::sys::meminfo::kib_to_mib;
use crate::sys::proc::{list_pids, read_comm, read_oom_score, read_status};
use crate::sys::root::SysRoot;

struct TaskRow {
    pid: u32,
    ppid: u32,
    badness: i32,
    oom_score: i32,
    oom_score_adj: i32,
    euid: u32,
    state: char,
    vm_size_mib: u64,
    vm_rss_mib: u64,
    vm_swap_mib: u64,
    name: String,
    extra: String,
}

/// Format the full `--tasks` process table sorted by descending badness.
pub fn format_tasks_table(
    root: &SysRoot,
    scoring: &ScoringConfig,
    extra: ExtraTableInfo,
    self_pid: u32,
) -> io::Result<String> {
    let pids = list_pids(root)?;
    let mut rows = Vec::with_capacity(pids.len());

    for pid in pids {
        if pid == 1 || pid == self_pid {
            continue;
        }
        let Ok(Some(status)) = read_status(root, pid) else {
            continue;
        };
        let Ok(Some(oom_score)) = read_oom_score(root, pid) else {
            continue;
        };
        if status.vm_rss_kib == 0 && status.vm_swap_kib == 0 && oom_score <= 0 {
            continue;
        }
        let Some(scored_extra) = score_process_with_extra(
            root,
            pid,
            Some(oom_score),
            Some(status.euid),
            scoring,
            extra,
            self_pid,
        ) else {
            continue;
        };

        rows.push(TaskRow {
            pid,
            ppid: status.ppid,
            badness: scored_extra.scored.badness,
            oom_score,
            oom_score_adj: scored_extra.oom_score_adj,
            euid: status.euid,
            state: status.state,
            vm_size_mib: kib_to_mib(status.vm_size_kib),
            vm_rss_mib: kib_to_mib(status.vm_rss_kib),
            vm_swap_mib: kib_to_mib(status.vm_swap_kib),
            name: sanitize_terminal_text(&status.name),
            extra: sanitize_terminal_text(&scored_extra.extra),
        });
    }

    rows.sort_by(|left, right| {
        right
            .badness
            .cmp(&left.badness)
            .then_with(|| right.oom_score.cmp(&left.oom_score))
            .then_with(|| right.pid.cmp(&left.pid))
    });

    let pid_w = rows
        .iter()
        .map(|row| decimal_width(row.pid as u64))
        .max()
        .unwrap_or(0)
        .max(7);
    let ppid_w = rows
        .iter()
        .map(|row| decimal_width(row.ppid as u64))
        .max()
        .unwrap_or(0)
        .max(7);
    let badness_w = rows
        .iter()
        .map(|row| row.badness.to_string().len())
        .max()
        .unwrap_or(0)
        .max(7);
    let uid_w = rows
        .iter()
        .map(|row| decimal_width(row.euid as u64))
        .max()
        .unwrap_or(0)
        .max(10);
    let vsize_w = rows
        .iter()
        .map(|row| decimal_width(row.vm_size_mib))
        .max()
        .unwrap_or(0)
        .max(6);
    let vrss_w = rows
        .iter()
        .map(|row| decimal_width(row.vm_rss_mib))
        .max()
        .unwrap_or(0)
        .max(5);
    let vswap_w = rows
        .iter()
        .map(|row| decimal_width(row.vm_swap_mib))
        .max()
        .unwrap_or(0)
        .max(6);

    let extra_header = extra.column_header();
    let extra_sep = if extra == ExtraTableInfo::None {
        String::new()
    } else {
        format!("  {}", "-".repeat(extra_header.len().max(15)))
    };

    let sep_line = format!(
        "#{pid_d}  {ppid_d}  {bad_d}  ---------  -------------  {uid_d}  -  {vsz_d}  {vrss_d}  {vsw_d}  ---------------{extra_sep}",
        pid_d = "-".repeat(pid_w),
        ppid_d = "-".repeat(ppid_w),
        bad_d = "-".repeat(badness_w),
        uid_d = "-".repeat(uid_w),
        vsz_d = "-".repeat(vsize_w),
        vrss_d = "-".repeat(vrss_w),
        vsw_d = "-".repeat(vswap_w),
    );
    let hr = "#".repeat(sep_line.len());

    let mut out = String::with_capacity(4096);
    let _ = writeln!(out, "Tasks state (memory values in mebibytes):");
    let _ = writeln!(out, "{hr}");
    let _ = writeln!(
        out,
        "#{:>pid_w$}  {:>ppid_w$}  {:>badness_w$}  oom_score  oom_score_adj  {:>uid_w$}  S  {:>vsize_w$}  {:>vrss_w$}  {:>vswap_w$}  {:<15}{}",
        "PID",
        "PPID",
        "badness",
        "eUID",
        "VmSize",
        "VmRSS",
        "VmSwap",
        "Name",
        if extra == ExtraTableInfo::None {
            String::new()
        } else {
            format!("  {extra_header}")
        },
    );
    let _ = writeln!(out, "{sep_line}");

    for row in &rows {
        let extra_col = if extra == ExtraTableInfo::None {
            String::new()
        } else {
            format!("  {}", row.extra)
        };
        let _ = writeln!(
            out,
            "#{:>pid_w$}  {:>ppid_w$}  {:>badness_w$}  {:>9}  {:>13}  {:>uid_w$}  {}  {:>vsize_w$}  {:>vrss_w$}  {:>vswap_w$}  {:<15}{extra_col}",
            row.pid,
            row.ppid,
            row.badness,
            row.oom_score,
            row.oom_score_adj,
            row.euid,
            row.state,
            row.vm_size_mib,
            row.vm_rss_mib,
            row.vm_swap_mib,
            row.name,
        );
    }

    let _ = writeln!(out, "{hr}");
    let _ = write!(
        out,
        "Found {} tasks with non-zero memory or oom_score (except init and self)",
        rows.len()
    );

    Ok(out)
}

/// Format a compact `TOP-N` table of highest-badness processes for corrective action logs.
pub fn format_top_badness(root: &SysRoot, victims: &[ScoredProcess], limit: usize) -> String {
    let top_n = victims.len().min(limit);
    let mut out = String::with_capacity(512);
    let _ = writeln!(out, "TOP-{top_n} tasks by badness:");
    let _ = writeln!(out, "  Name                PID badness");
    let _ = write!(out, "  --------------- ------- -------");

    for victim in victims.iter().take(top_n) {
        let name = read_comm(root, victim.pid)
            .ok()
            .flatten()
            .map(|raw| sanitize_terminal_text(&raw))
            .unwrap_or_default();
        let _ = write!(
            out,
            "\n  {:<15} {:>7} {:>7}",
            name, victim.pid, victim.badness
        );
    }

    out
}

fn decimal_width(val: u64) -> usize {
    if val == 0 {
        1
    } else {
        (val.ilog10() as usize) + 1
    }
}
