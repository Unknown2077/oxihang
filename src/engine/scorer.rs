use crate::config::{BadnessField, ExtraTableInfo, ScoringConfig};
use crate::sys::proc::{
    CgroupInfo, read_cgroups, read_cmdline, read_comm, read_cwd_realpath, read_environ,
    read_exe_realpath, read_oom_score, read_oom_score_adj, read_status,
};
use crate::sys::root::SysRoot;

/// Badness score and kernel `oom_score` computed for a candidate PID.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScoredProcess {
    pub pid: u32,
    pub badness: i32,
    pub oom_score: i32,
}

/// Combined scoring output and requested extra field for `--tasks` (avoids duplicate `/proc` reads).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScoredWithExtra {
    pub scored: ScoredProcess,
    pub oom_score_adj: i32,
    pub extra: String,
}

#[derive(Default)]
struct LazyProcFields {
    oom_score_adj: Option<i32>,
    name: Option<String>,
    cgroups: Option<CgroupInfo>,
    uid: Option<String>,
    realpath: Option<String>,
    cwd: Option<String>,
    cmdline: Option<String>,
    environ: Option<String>,
}

impl LazyProcFields {
    fn oom_score_adj(&mut self, root: &SysRoot, pid: u32) -> i32 {
        *self
            .oom_score_adj
            .get_or_insert_with(|| read_oom_score_adj(root, pid).ok().flatten().unwrap_or(0))
    }

    fn field_value(&mut self, root: &SysRoot, pid: u32, field: BadnessField) -> &str {
        match field {
            BadnessField::Name => self
                .name
                .get_or_insert_with(|| read_comm(root, pid).ok().flatten().unwrap_or_default())
                .as_str(),
            BadnessField::CgroupV1 => self
                .cgroups
                .get_or_insert_with(|| read_cgroups(root, pid).ok().flatten().unwrap_or_default())
                .v1
                .as_str(),
            BadnessField::CgroupV2 => self
                .cgroups
                .get_or_insert_with(|| read_cgroups(root, pid).ok().flatten().unwrap_or_default())
                .v2
                .as_str(),
            BadnessField::Uid => self
                .uid
                .get_or_insert_with(|| {
                    read_status(root, pid)
                        .ok()
                        .flatten()
                        .map(|status| status.euid.to_string())
                        .unwrap_or_default()
                })
                .as_str(),
            BadnessField::Realpath => self
                .realpath
                .get_or_insert_with(|| {
                    read_exe_realpath(root, pid)
                        .ok()
                        .flatten()
                        .unwrap_or_default()
                })
                .as_str(),
            BadnessField::Cwd => self
                .cwd
                .get_or_insert_with(|| {
                    read_cwd_realpath(root, pid)
                        .ok()
                        .flatten()
                        .unwrap_or_default()
                })
                .as_str(),
            BadnessField::Cmdline => self
                .cmdline
                .get_or_insert_with(|| read_cmdline(root, pid).ok().flatten().unwrap_or_default())
                .as_str(),
            BadnessField::Environ => self
                .environ
                .get_or_insert_with(|| read_environ(root, pid).ok().flatten().unwrap_or_default())
                .as_str(),
        }
    }

    fn extra_column(&mut self, root: &SysRoot, pid: u32, extra: ExtraTableInfo) -> String {
        let field = match extra {
            ExtraTableInfo::None => return String::new(),
            ExtraTableInfo::CgroupV1 => BadnessField::CgroupV1,
            ExtraTableInfo::CgroupV2 => BadnessField::CgroupV2,
            ExtraTableInfo::Realpath => BadnessField::Realpath,
            ExtraTableInfo::Cwd => BadnessField::Cwd,
            ExtraTableInfo::Cmdline => BadnessField::Cmdline,
            ExtraTableInfo::Environ => BadnessField::Environ,
        };
        self.field_value(root, pid, field).to_owned()
    }
}

/// Score a candidate process. Returns `None` for PID 1, `self_pid`, or vanished processes.
pub fn score_process(
    root: &SysRoot,
    pid: u32,
    preloaded_oom_score: Option<i32>,
    scoring: &ScoringConfig,
    self_pid: u32,
) -> Option<ScoredProcess> {
    if pid == 1 || pid == self_pid {
        return None;
    }

    let oom_score = match preloaded_oom_score {
        Some(score) => score,
        None => read_oom_score(root, pid).ok().flatten()?,
    };

    if oom_score == 0 {
        return Some(ScoredProcess {
            pid,
            badness: 0,
            oom_score: 0,
        });
    }

    let mut cache = LazyProcFields::default();
    let badness = evaluate_badness(root, pid, oom_score, scoring, &mut cache);

    Some(ScoredProcess {
        pid,
        badness,
        oom_score,
    })
}

/// Score a process and extract `oom_score_adj` plus the requested extra column using one cached reader.
pub fn score_process_with_extra(
    root: &SysRoot,
    pid: u32,
    preloaded_oom_score: Option<i32>,
    preloaded_euid: Option<u32>,
    scoring: &ScoringConfig,
    extra: ExtraTableInfo,
    self_pid: u32,
) -> Option<ScoredWithExtra> {
    if pid == 1 || pid == self_pid {
        return None;
    }

    let oom_score = match preloaded_oom_score {
        Some(score) => score,
        None => read_oom_score(root, pid).ok().flatten()?,
    };
    let oom_score_adj = read_oom_score_adj(root, pid).ok().flatten().unwrap_or(0);
    let mut cache = LazyProcFields {
        oom_score_adj: Some(oom_score_adj),
        uid: preloaded_euid.map(|uid| uid.to_string()),
        ..Default::default()
    };

    let badness = if oom_score == 0 {
        0
    } else {
        evaluate_badness(root, pid, oom_score, scoring, &mut cache)
    };
    let extra_value = cache.extra_column(root, pid, extra);

    Some(ScoredWithExtra {
        scored: ScoredProcess {
            pid,
            badness,
            oom_score,
        },
        oom_score_adj,
        extra: extra_value,
    })
}

fn evaluate_badness(
    root: &SysRoot,
    pid: u32,
    oom_score: i32,
    scoring: &ScoringConfig,
    cache: &mut LazyProcFields,
) -> i32 {
    let mut badness = oom_score;

    if scoring.ignore_positive_oom_score_adj {
        let adj = cache.oom_score_adj(root, pid);
        if adj > 0 {
            badness = badness.saturating_sub(adj.saturating_mul(2) / 3);
        }
    }

    for rule in &scoring.rules {
        let value = cache.field_value(root, pid, rule.field);
        if rule.regex.is_match(value)
            && (rule.adjustment <= 0 || cache.oom_score_adj(root, pid) >= 0)
        {
            badness = badness.saturating_add(rule.adjustment);
        }
    }

    badness.max(0)
}
