use std::fs;
use std::io::{Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use oxihang::action::dbus::{
    DbusAddress, DbusError, NotificationPayload, encode_hello, encode_notify, ping_dbus_hello,
    read_message, send_dbus_notification,
};
use oxihang::action::exec::{
    CommandOutcome, CommandRunner, ExecError, expand_template_args, extract_service_name,
    inspect_command_template, run_command_with_timeout, split_command_args,
};
use oxihang::action::notify::{
    DesktopSession, Notifier, discover_sessions, format_custom_action_notification,
    format_low_memory_warning, format_signal_notification, is_valid_session_socket,
    parse_unix_dbus_address,
};
use oxihang::cli::{CliAction, CliError, GenerateProfile, parse_args};
use oxihang::config::{
    BadnessField, BadnessRule, ConfigError, ExtraTableInfo, GenerateError, ResolvedProfile,
    ScoringConfig, SystemProbe, ThresholdValue, format_config, generate_config, parse_config_file,
    parse_config_str, render_generated_config,
};
use oxihang::engine::monitor::{
    MonitorState, TriggerLevel, compute_sleep_duration, should_sample_psi,
};
use oxihang::engine::scorer::{score_process, score_process_with_extra};
use oxihang::engine::table::format_tasks_table;
use oxihang::engine::victim::{
    ActionDecision, VictimCache, VictimState, apply_corrective_action, cache_expiry_secs,
    check_victim_state, decide_action_signal,
};
use oxihang::logging::{ActionStats, Logger, format_duration, sanitize_terminal_text};
use oxihang::sys::kmsg::{KmsgOomEvent, KmsgState, parse_kmsg_line, start_kmsg_watcher};
use oxihang::sys::meminfo::{MemInfoError, MemInfoReader, MemorySnapshot};
use oxihang::sys::os::{
    Signal, SignalError, effective_uid, send_signal_verified, set_thread_credentials,
    spawn_signal_masked_thread,
};
use oxihang::sys::proc::{
    ProcessId, parse_cgroups_text, parse_stat_line, parse_status_text, read_ancestry, read_cmdline,
    read_comm, read_environ,
};
use oxihang::sys::psi::{PsiMetric, PsiReader, PsiSnapshot, parse_psi_str};
use oxihang::sys::root::SysRoot;
use oxihang::sys::zram::read_zram_used_kib;

static NEXT_TMP_ID: AtomicU64 = AtomicU64::new(1);

struct TestRoot {
    base: PathBuf,
}

impl TestRoot {
    fn new(label: &str) -> Self {
        let id = NEXT_TMP_ID.fetch_add(1, Ordering::Relaxed);
        let base =
            std::env::temp_dir().join(format!("oxihang_test_{label}_{}_{id}", std::process::id()));
        fs::create_dir_all(base.join("proc")).expect("create mock proc");
        fs::create_dir_all(base.join("sys/block")).expect("create mock sys/block");
        Self { base }
    }

    fn sys_root(&self) -> SysRoot {
        SysRoot::from_base(&self.base)
    }

    fn write(&self, rel: &str, content: &str) {
        let path = self.base.join(rel);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).expect("create parent dir");
        }
        fs::write(path, content).expect("write fixture file");
    }

    fn symlink(&self, rel_link: &str, target: &Path) {
        let link_path = self.base.join(rel_link);
        if let Some(parent) = link_path.parent() {
            fs::create_dir_all(parent).expect("create symlink parent");
        }
        std::os::unix::fs::symlink(target, link_path).expect("create symlink");
    }
}

impl Drop for TestRoot {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.base);
    }
}

const DESKTOP_CONFIG_FIXTURE: &str = r#"
@check_kmsg
@debug_kmsg
zram_checking_enabled = True
psi_checking_enabled = True
psi_path = /proc/pressure/memory
psi_metrics = full_avg10
psi_excess_duration = 30
psi_post_action_delay = 15
fill_rate_mem = 6000
fill_rate_swap = 2000
fill_rate_zram = 4000
max_sleep = 3
min_sleep = 0.1
post_action_gui_notifications = True
hide_corrective_action_type = False
low_memory_warnings_enabled = True
warning_exe =
warning_threshold_min_mem = 20 %
warning_threshold_min_swap = 500 M
warning_threshold_max_zram = 45 %
warning_threshold_max_psi = 10
min_post_warning_delay = 60
env_cache_time = 300
soft_threshold_min_mem = 5 %
soft_threshold_min_swap = 10 %
soft_threshold_max_zram = 55 %
soft_threshold_max_psi = 40
hard_threshold_min_mem = 2 %
hard_threshold_min_swap = 4 %
hard_threshold_max_zram = 60 %
hard_threshold_max_psi = 90
ignore_positive_oom_score_adj = True
@BADNESS_ADJ_RE_NAME 200 /// ^Web Content$
@BADNESS_ADJ_RE_CGROUP_V1 -50 /// ^/user\.slice/
@BADNESS_ADJ_RE_CGROUP_V2 100 /// ^/workload
@BADNESS_ADJ_RE_UID -100 /// ^0$
@BADNESS_ADJ_RE_REALPATH 900 /// ^/usr/bin/stress$
@BADNESS_ADJ_RE_CWD 200 /// ^/home/
@BADNESS_ADJ_RE_CMDLINE 200 /// --type=renderer
@BADNESS_ADJ_RE_ENVIRON 100 /// USER=user
@SOFT_ACTION_RE_NAME ^foo$ /// kill -USR1 $PID
@SOFT_ACTION_RE_CGROUP_V2 /bar\.service$ /// systemctl restart $SERVICE
max_soft_exit_time = 10
post_kill_exe =
min_badness = 1
post_soft_action_delay = 3
post_zombie_delay = 0.1
victim_cache_time = 10
exe_timeout = 20
print_config_at_startup = False
print_mem_check_results = False
min_mem_report_interval = 60
print_proc_table = False
extra_table_info = cmdline
print_victim_status = True
print_victim_cmdline = False
max_victim_ancestry_depth = 3
print_statistics = True
debug_psi = False
debug_gui_notifications = False
debug_sleep = False
debug_threading = False
separate_log = False
"#;

const MEM_TOTAL_16G_KIB: u64 = 16 * 1024 * 1024;

#[test]
fn parses_default_shipped_config() {
    let config_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("config/oxihang.conf");
    let config = parse_config_file(&config_path, MEM_TOTAL_16G_KIB).expect("parse default config");
    assert!(config.psi.checking_enabled);
    assert!(!config.zram.checking_enabled);
    assert_eq!(config.action.min_badness, 1);

    let formatted = format_config(&config, MEM_TOTAL_16G_KIB, MEM_TOTAL_16G_KIB);
    assert!(formatted.contains("psi_checking_enabled:    True"));
    assert!(formatted.contains("soft_threshold_min_mem:"));
}

#[test]
fn parses_desktop_fixture_and_fixes_swap_mib_to_kib() {
    let bom_and_inline = format!(
        "\u{FEFF}{}",
        DESKTOP_CONFIG_FIXTURE
            .replace("min_sleep = 0.1", "min_sleep = 0.1 # fast")
            .replace("warning_exe =", "warning_exe = echo \"disk #1\" # alert")
    );
    let config = parse_config_str(&bom_and_inline, MEM_TOTAL_16G_KIB)
        .expect("parse desktop fixture with BOM and inline comments");

    assert_eq!(config.notify.warning_exe, "echo \"disk #1\"");
    assert_eq!(
        config.thresholds.warn_min_swap,
        ThresholdValue::KiB(500 * 1024)
    );
    assert_eq!(
        config.thresholds.warn_min_swap.resolve_kib(1024 * 1024),
        512_000
    );
    assert!(config.kmsg.check_kmsg);
    assert!(config.kmsg.debug_kmsg);
    assert_eq!(config.action.soft_actions.len(), 2);
    assert_eq!(config.scoring.rules.len(), 8);
    assert_eq!(config.scoring.rules[0].field, BadnessField::Name);
    assert_eq!(config.verbosity.extra_table_info, ExtraTableInfo::Cmdline);
    assert!(config.deferred.enabled_notices().is_empty());
}

#[test]
fn rejects_invalid_config_cases() {
    let duplicate = format!("{DESKTOP_CONFIG_FIXTURE}\nmin_badness = 5\n");
    assert!(matches!(
        parse_config_str(&duplicate, MEM_TOTAL_16G_KIB),
        Err(ConfigError::DuplicateKey(_))
    ));

    let missing = DESKTOP_CONFIG_FIXTURE.replace("min_badness = 1", "");
    assert!(matches!(
        parse_config_str(&missing, MEM_TOTAL_16G_KIB),
        Err(ConfigError::MissingKey("min_badness"))
    ));

    let bad_mem_pct = DESKTOP_CONFIG_FIXTURE.replace(
        "soft_threshold_min_mem = 5 %",
        "soft_threshold_min_mem = 60 %",
    );
    assert!(matches!(
        parse_config_str(&bad_mem_pct, MEM_TOTAL_16G_KIB),
        Err(ConfigError::InvalidValue {
            key: "soft_threshold_min_mem",
            ..
        })
    ));

    let bad_zram_pct = DESKTOP_CONFIG_FIXTURE.replace(
        "soft_threshold_max_zram = 55 %",
        "soft_threshold_max_zram = 5 %",
    );
    assert!(matches!(
        parse_config_str(&bad_zram_pct, MEM_TOTAL_16G_KIB),
        Err(ConfigError::InvalidValue {
            key: "soft_threshold_max_zram",
            ..
        })
    ));

    let bad_sleep = DESKTOP_CONFIG_FIXTURE.replace("min_sleep = 0.1", "min_sleep = 5");
    assert!(matches!(
        parse_config_str(&bad_sleep, MEM_TOTAL_16G_KIB),
        Err(ConfigError::InvalidValue {
            key: "min_sleep",
            ..
        })
    ));

    let bad_ancestry = DESKTOP_CONFIG_FIXTURE.replace(
        "max_victim_ancestry_depth = 3",
        "max_victim_ancestry_depth = 0",
    );
    assert!(matches!(
        parse_config_str(&bad_ancestry, MEM_TOTAL_16G_KIB),
        Err(ConfigError::InvalidValue {
            key: "max_victim_ancestry_depth",
            ..
        })
    ));

    let bad_regex = DESKTOP_CONFIG_FIXTURE.replace(
        "@BADNESS_ADJ_RE_NAME 200 /// ^Web Content$",
        "@BADNESS_ADJ_RE_NAME 200 /// [unclosed",
    );
    assert!(matches!(
        parse_config_str(&bad_regex, MEM_TOTAL_16G_KIB),
        Err(ConfigError::InvalidRegex { .. })
    ));

    let unknown_dir = format!("{DESKTOP_CONFIG_FIXTURE}\n@bogus_directive\n");
    assert!(matches!(
        parse_config_str(&unknown_dir, MEM_TOTAL_16G_KIB),
        Err(ConfigError::UnknownDirective { .. })
    ));

    let extra_kmsg = DESKTOP_CONFIG_FIXTURE.replace("@check_kmsg", "@check_kmsg extra");
    assert!(matches!(
        parse_config_str(&extra_kmsg, MEM_TOTAL_16G_KIB),
        Err(ConfigError::InvalidLine { .. })
    ));

    let unknown_key = format!("{DESKTOP_CONFIG_FIXTURE}\nfoo_bar = True\n");
    assert!(matches!(
        parse_config_str(&unknown_key, MEM_TOTAL_16G_KIB),
        Err(ConfigError::UnknownKey(k)) if k == "foo_bar"
    ));

    for extreme in [
        ("max_sleep = 3", "max_sleep = 1e20"),
        ("min_sleep = 0.1", "min_sleep = 1e20"),
        ("exe_timeout = 20", "exe_timeout = 1e20"),
        ("fill_rate_mem = 6000", "fill_rate_mem = 1e308"),
        (
            "max_victim_ancestry_depth = 3",
            "max_victim_ancestry_depth = 2147483647",
        ),
        ("min_badness = 1", "min_badness = 999999"),
    ] {
        let cfg = DESKTOP_CONFIG_FIXTURE.replace(extreme.0, extreme.1);
        assert!(
            parse_config_str(&cfg, MEM_TOTAL_16G_KIB).is_err(),
            "should reject {}",
            extreme.1
        );
    }

    for inverted in [
        (
            "hard_threshold_min_mem = 2 %",
            "hard_threshold_min_mem = 15 %",
        ),
        ("hard_threshold_max_psi = 90", "hard_threshold_max_psi = 10"),
        (
            "hard_threshold_max_zram = 60 %",
            "hard_threshold_max_zram = 20 %",
        ),
        (
            "hard_threshold_min_swap = 4 %",
            "hard_threshold_min_swap = 20 %",
        ),
    ] {
        let cfg = DESKTOP_CONFIG_FIXTURE.replace(inverted.0, inverted.1);
        assert!(
            parse_config_str(&cfg, MEM_TOTAL_16G_KIB).is_err(),
            "should reject {}",
            inverted.1
        );
    }

    let bad_warn_cmd =
        DESKTOP_CONFIG_FIXTURE.replace("warning_exe =", "warning_exe = /bin/echo \"unclosed");
    assert!(matches!(
        parse_config_str(&bad_warn_cmd, MEM_TOTAL_16G_KIB),
        Err(ConfigError::InvalidValue {
            key: "warning_exe",
            ..
        })
    ));

    let empty_soft_cmd = DESKTOP_CONFIG_FIXTURE.replace(
        "@SOFT_ACTION_RE_NAME ^foo$ /// kill -USR1 $PID",
        "@SOFT_ACTION_RE_NAME ^foo$ ///   ",
    );
    assert!(parse_config_str(&empty_soft_cmd, MEM_TOTAL_16G_KIB).is_err());

    let empty_re = DESKTOP_CONFIG_FIXTURE.replace(
        "@BADNESS_ADJ_RE_NAME 200 /// ^Web Content$",
        "@BADNESS_ADJ_RE_NAME 200 ///   ",
    );
    assert!(parse_config_str(&empty_re, MEM_TOTAL_16G_KIB).is_err());

    let huge_adj = DESKTOP_CONFIG_FIXTURE.replace(
        "@BADNESS_ADJ_RE_NAME 200 /// ^Web Content$",
        "@BADNESS_ADJ_RE_NAME 10001 /// ^Web Content$",
    );
    let huge_adj_err =
        parse_config_str(&huge_adj, MEM_TOTAL_16G_KIB).expect_err("must reject 10001");
    assert!(matches!(
        huge_adj_err,
        ConfigError::InvalidAdjustment { .. }
    ));
    assert!(huge_adj_err.to_string().contains("[-10000; 10000]"));

    // 1e308 error stays concise instead of expanding a 309-digit integer.
    let err_1e308 = parse_config_str(
        &DESKTOP_CONFIG_FIXTURE.replace("fill_rate_mem = 6000", "fill_rate_mem = 1e308"),
        MEM_TOTAL_16G_KIB,
    )
    .expect_err("must reject 1e308");
    assert!(err_1e308.to_string().len() < 120);

    // Mixed-unit swap threshold check rejects hard > soft when host swap_total is known.
    let mixed_swap_cfg = parse_config_str(
        &DESKTOP_CONFIG_FIXTURE.replace(
            "hard_threshold_min_swap = 4 %",
            "hard_threshold_min_swap = 7000 M",
        ),
        MEM_TOTAL_16G_KIB,
    )
    .expect("mixed swap parses statically");
    assert!(
        mixed_swap_cfg
            .validate_swap_thresholds(8 * 1024 * 1024)
            .is_err()
    );

    // Inverted warning threshold, swapless PSI notice, and unimplemented flags emit clear warnings.
    let warn_cfg_str = DESKTOP_CONFIG_FIXTURE
        .replace(
            "warning_threshold_min_mem = 20 %",
            "warning_threshold_min_mem = 1 %",
        )
        .replace("debug_threading = False", "debug_threading = True")
        .replace("separate_log = False", "separate_log = True");
    let warn_cfg = parse_config_str(&warn_cfg_str, MEM_TOTAL_16G_KIB).expect("warn cfg");
    let warnings = warn_cfg.validation_warnings(MEM_TOTAL_16G_KIB, 0);
    assert_eq!(warnings.len(), 3);
    assert!(warnings[0].contains("debug_threading"));
    assert!(warnings[0].contains("separate_log"));
    assert!(warnings[1].contains("SwapTotal is 0"));
    assert!(warnings[2].contains("warning_threshold_min_mem"));
}

#[test]
fn meminfo_reader_handles_reordering_reuse_and_zfs_arc() {
    let root = TestRoot::new("meminfo");
    root.write(
        "proc/meminfo",
        "SwapFree:        102400 kB\n\
         MemAvailable:    500000 kB\n\
         Shmem:             8000 kB\n\
         SReclaimable:     20000 kB\n\
         MemTotal:       2000000 kB\n\
         Buffers:          10000 kB\n\
         Cached:          100000 kB\n\
         MemFree:         300000 kB\n\
         SwapTotal:       204800 kB\n",
    );
    root.write(
        "proc/spl/kstat/zfs/arcstats",
        "12 1 0x01 100 0 0 0\n\
         name type data\n\
         c_min 4 104857600\n\
         size 4 209715200\n\
         arc_meta_min 4 10485760\n\
         arc_meta_used 4 31457280\n",
    );

    let mut reader = MemInfoReader::new(&root.sys_root()).expect("open meminfo");
    assert!(reader.has_zfs());
    let snap = reader.read().expect("read meminfo 1");
    assert_eq!(snap.mem_total_kib, 2_000_000);
    assert_eq!(snap.mem_available_kib, 500_000);
    assert_eq!(snap.swap_free_kib, 102_400);
    // Reclaimable ARC uses (size - c_min) without double-counting arc_meta_used: (200 MiB - 100 MiB) = 102_400 KiB.
    assert_eq!(snap.zfs_arc_reclaimable_kib, 102_400);
    assert_eq!(snap.effective_available_kib(), 602_400);

    // effective_available_kib clamps at mem_total_kib.
    let clamped = MemorySnapshot {
        mem_total_kib: 1_000_000,
        mem_available_kib: 900_000,
        zfs_arc_reclaimable_kib: 300_000,
        ..Default::default()
    };
    assert_eq!(clamped.effective_available_kib(), 1_000_000);

    // Overwrite meminfo and verify persistent reader picks up changes.
    root.write(
        "proc/meminfo",
        "MemTotal:       2000000 kB\n\
         MemFree:          50000 kB\n\
         MemAvailable:    100000 kB\n\
         SwapTotal:       204800 kB\n\
         SwapFree:         51200 kB\n",
    );
    let snap2 = reader.read().expect("read meminfo 2");
    assert_eq!(snap2.mem_available_kib, 100_000);
    assert_eq!(snap2.swap_free_kib, 51_200);
}

#[test]
fn meminfo_requires_mem_available() {
    let root = TestRoot::new("meminfo_missing");
    root.write("proc/meminfo", "MemTotal: 1000000 kB\nMemFree: 500000 kB\n");
    let mut reader = MemInfoReader::new(&root.sys_root()).expect("open");
    assert!(matches!(
        reader.read(),
        Err(MemInfoError::MissingField("MemAvailable"))
    ));
}

#[test]
fn zram_sums_mm_stat_and_legacy_devices() {
    let root = TestRoot::new("zram");
    root.write("sys/block/zram0/mm_stat", "1048576 524288 614400 0 0 0 0\n");
    root.write("sys/block/zram1/mem_used_total", "409600\n");
    root.write("sys/block/sda/size", "1000000\n");

    let used_kib = read_zram_used_kib(&root.sys_root());
    assert_eq!(used_kib, (614_400 + 409_600) / 1024);
}

#[test]
fn psi_parses_all_six_metrics_and_monitor_accumulates_duration() {
    let psi_text = "some avg10=12.50 avg60=8.25 avg300=2.10 total=999\n\
                    full avg10=45.00 avg60=20.00 avg300=5.50 total=888\n";
    let psi = parse_psi_str(psi_text).expect("parse psi");
    assert_eq!(psi.value(PsiMetric::SomeAvg10), 12.50);
    assert_eq!(psi.value(PsiMetric::SomeAvg60), 8.25);
    assert_eq!(psi.value(PsiMetric::SomeAvg300), 2.10);
    assert_eq!(psi.value(PsiMetric::FullAvg10), 45.00);
    assert_eq!(psi.value(PsiMetric::FullAvg60), 20.00);
    assert_eq!(psi.value(PsiMetric::FullAvg300), 5.50);

    let config = parse_config_str(DESKTOP_CONFIG_FIXTURE, MEM_TOTAL_16G_KIB).expect("config");
    let t0 = Instant::now();
    // Simulate post_action_delay already satisfied (>15s ago).
    let mut state = MonitorState::with_last_action(t0, t0);
    let low_mem = MemorySnapshot {
        mem_total_kib: MEM_TOTAL_16G_KIB,
        mem_available_kib: MEM_TOTAL_16G_KIB / 25, // 4%, below soft 5%
        swap_total_kib: 1_000_000,
        swap_free_kib: 500_000, // swap not below 10%, so only PSI triggers
        ..Default::default()
    };

    // First sample starts duration at 0.0 -> not >= 30s yet.
    let eval1 = state.evaluate(
        t0 + Duration::from_secs(20),
        &config,
        low_mem,
        0,
        Some(psi),
        true,
    );
    assert_eq!(eval1.level, TriggerLevel::Warn);
    assert_eq!(state.psi_soft_duration_secs(), Some(0.0));

    // +20s -> duration = 20s (< 30s)
    let eval2 = state.evaluate(
        t0 + Duration::from_secs(40),
        &config,
        low_mem,
        0,
        Some(PsiSnapshot {
            full_avg10: 45.0,
            ..psi
        }),
        true,
    );
    assert_eq!(eval2.level, TriggerLevel::Warn);
    assert_eq!(state.psi_soft_duration_secs(), Some(20.0));

    // +15s -> duration = 35s (>= 30s) and post_action_elapsed = 55s (>= 15s) -> Soft!
    let eval3 = state.evaluate(
        t0 + Duration::from_secs(55),
        &config,
        low_mem,
        0,
        Some(psi),
        true,
    );
    assert_eq!(eval3.level, TriggerLevel::Soft);
}

#[test]
fn sleep_duration_clamps_and_accounts_for_zram() {
    let config = parse_config_str(DESKTOP_CONFIG_FIXTURE, MEM_TOTAL_16G_KIB).expect("config");
    let abundant = MemorySnapshot {
        mem_total_kib: MEM_TOTAL_16G_KIB,
        mem_available_kib: MEM_TOTAL_16G_KIB,
        swap_total_kib: 8_000_000,
        swap_free_kib: 8_000_000,
        ..Default::default()
    };
    assert_eq!(
        compute_sleep_duration(&config, &abundant, 0),
        Duration::from_secs_f64(3.0)
    );

    let critical = MemorySnapshot {
        mem_total_kib: MEM_TOTAL_16G_KIB,
        mem_available_kib: 100,
        swap_total_kib: 8_000_000,
        swap_free_kib: 100,
        ..Default::default()
    };
    assert_eq!(
        compute_sleep_duration(&config, &critical, MEM_TOTAL_16G_KIB),
        Duration::from_secs_f64(0.1)
    );
}

#[test]
fn proc_parsers_handle_tricky_comm_missing_swap_cgroups_and_ancestry() {
    let stat_line =
        "123 (Web Content (1)) S 42 42 99 0 -1 4194304 100 0 0 0 10 5 0 0 20 0 4 0 555555 1000 500";
    let stat = parse_stat_line(stat_line).expect("parse stat");
    assert_eq!(stat.state, 'S');
    assert_eq!(stat.session_id, 99);
    assert_eq!(stat.starttime_ticks, 555_555);

    let status_text = "\
Name:\tWeb Content\n\
State:\tS (sleeping)\n\
PPid:\t42\n\
Uid:\t1000\t1001\t1000\t1000\n\
Gid:\t100\t101\t100\t100\n\
RssAnon:\tnot-a-number\n\
VmRSS:\t20480 kB\n";
    let status = parse_status_text(status_text).expect("parse status");
    assert_eq!(status.name, "Web Content");
    assert_eq!(status.euid, 1001);
    assert_eq!(status.egid, 101);
    assert_eq!(status.vm_size_kib, 0);
    assert_eq!(status.vm_rss_kib, 20480);
    assert_eq!(status.vm_swap_kib, 0);
    assert_eq!(status.rss_anon_kib, None);

    // Missing Gid: must be rejected so missing fields never default to root group 0.
    assert!(
        parse_status_text("Name:\tx\nState:\tS\nPPid:\t1\nUid:\t1000\t1000\t1000\t1000\n")
            .is_none()
    );

    let cg_text = "1:name=systemd:/user.slice/user-1000.slice\n0::/user.slice/app.scope\n";
    let cg = parse_cgroups_text(cg_text);
    assert_eq!(cg.v1, "/user.slice/user-1000.slice");
    assert_eq!(cg.v2, "/user.slice/app.scope");

    let root = TestRoot::new("ancestry");
    root.write(
        "proc/100/status",
        "Name:\tchild\nState:\tS (sleeping)\nPPid:\t50\nUid:\t1000\t1000\t1000\t1000\nGid:\t1000\t1000\t1000\t1000\n",
    );
    root.write(
        "proc/50/status",
        "Name:\tparent\nState:\tS (sleeping)\nPPid:\t1\nUid:\t1000\t1000\t1000\t1000\nGid:\t1000\t1000\t1000\t1000\n",
    );
    root.write("proc/50/comm", "parent\n");
    root.write("proc/1/comm", "systemd\n");

    let chain = read_ancestry(&root.sys_root(), 100, 5);
    assert_eq!(
        chain,
        vec![(50, "parent".to_owned()), (1, "systemd".to_owned())]
    );
}

#[test]
fn scorer_applies_rules_protects_init_and_handles_negative_oom_score_adj() {
    let root = TestRoot::new("scorer");
    let config = parse_config_str(DESKTOP_CONFIG_FIXTURE, MEM_TOTAL_16G_KIB).expect("config");

    // PID 1 and self are always protected.
    root.write("proc/1/oom_score", "500\n");
    assert_eq!(
        score_process(&root.sys_root(), 1, None, &config.scoring, 999),
        None
    );
    assert_eq!(
        score_process(&root.sys_root(), 999, None, &config.scoring, 999),
        None
    );

    // oom_score == 0 stays 0 regardless of positive rules.
    root.write("proc/10/oom_score", "0\n");
    root.write("proc/10/comm", "Web Content\n");
    assert_eq!(
        score_process(&root.sys_root(), 10, None, &config.scoring, 999)
            .unwrap()
            .badness,
        0
    );

    // Positive oom_score_adj ignored (400 - 300*2/3 = 200), negative rule applies (-100),
    // positive rule applies because oom_score_adj >= 0 (+200) => 300.
    root.write("proc/20/oom_score", "400\n");
    root.write("proc/20/oom_score_adj", "300\n");
    root.write("proc/20/comm", "Web Content\n");
    root.write(
        "proc/20/status",
        "Name:\tWeb Content\nState:\tS\nPPid:\t1\nUid:\t0\t0\t0\t0\nGid:\t0\t0\t0\t0\n",
    );
    root.write("proc/20/cgroup", "0::/other\n");
    root.write("proc/20/cmdline", "firefox\0\n");
    root.write("proc/20/environ", "PATH=/usr/bin\0\n");
    let scored_20 = score_process(&root.sys_root(), 20, None, &config.scoring, 999).unwrap();
    assert_eq!(scored_20.badness, 300);

    // Negative oom_score_adj blocks positive badness rules (+200 skipped), negative still applies and clamps to 0.
    root.write("proc/30/oom_score", "50\n");
    root.write("proc/30/oom_score_adj", "-500\n");
    root.write("proc/30/comm", "Web Content\n");
    root.write(
        "proc/30/status",
        "Name:\tWeb Content\nState:\tS\nPPid:\t1\nUid:\t0\t0\t0\t0\nGid:\t0\t0\t0\t0\n",
    );
    root.write("proc/30/cgroup", "0::/other\n");
    root.write("proc/30/cmdline", "--type=renderer\0\n");
    root.write("proc/30/environ", "USER=user\0\n");
    let scored_30 = score_process(&root.sys_root(), 30, None, &config.scoring, 999).unwrap();
    assert_eq!(scored_30.badness, 0);

    // Realpath and CWD matching via symlinks.
    let bin_target = Path::new("/usr/bin/env");
    root.write("proc/40/oom_score", "100\n");
    root.write("proc/40/oom_score_adj", "0\n");
    root.write("proc/40/comm", "worker\n");
    root.write(
        "proc/40/status",
        "Name:\tworker\nState:\tS\nPPid:\t1\nUid:\t1000\t1000\t1000\t1000\nGid:\t1000\t1000\t1000\t1000\n",
    );
    root.write("proc/40/cgroup", "0::/workload\n");
    root.write("proc/40/cmdline", "worker\0\n");
    root.write("proc/40/environ", "USER=user\0\n");
    root.symlink("proc/40/exe", bin_target);
    root.symlink("proc/40/cwd", Path::new("/tmp"));
    let scored_40 = score_process(&root.sys_root(), 40, None, &config.scoring, 999).unwrap();
    // 100 (base) + 100 (cgroup_v2 /workload) + 100 (environ USER=user) = 300
    assert_eq!(scored_40.badness, 300);
}

#[test]
fn victim_cache_escalation_and_dry_run_corrective_action() {
    let root = TestRoot::new("victim");
    let sys_root = root.sys_root();
    let config = parse_config_str(DESKTOP_CONFIG_FIXTURE, MEM_TOTAL_16G_KIB).expect("config");

    let vid = ProcessId {
        pid: 555,
        starttime_ticks: 12345,
    };
    root.write(
        "proc/555/stat",
        "555 (hog) S 1 555 555 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 12345 100 100",
    );
    root.write("proc/555/statm", "1000 500 0 0 0 0 0\n");
    root.write("proc/555/comm", "hog\n");
    root.write("proc/555/oom_score", "800\n");
    root.write("proc/555/oom_score_adj", "0\n");
    root.write(
        "proc/555/status",
        "Name:\thog\nState:\tS (sleeping)\nPPid:\t1\nUid:\t1000\t1000\t1000\t1000\nGid:\t1000\t1000\t1000\t1000\nVmSize:\t102400 kB\nVmRSS:\t51200 kB\nVmSwap:\t0 kB\n",
    );
    root.write("proc/555/cgroup", "0::/user.slice\n");
    root.write("proc/1/comm", "systemd\n");
    root.write("proc/uptime", "1000.00 2000.00\n");

    root.write(
        "proc/meminfo",
        "MemTotal:       16777216 kB\n\
         MemFree:          100000 kB\n\
         MemAvailable:     600000 kB\n\
         SwapTotal:       2000000 kB\n\
         SwapFree:         150000 kB\n",
    );
    root.write(
        "proc/pressure/memory",
        "some avg10=1.00 avg60=1.00 avg300=1.00 total=10\n\
         full avg10=0.50 avg60=0.50 avg300=0.50 total=5\n",
    );

    // Check escalation state machine cleanly with synthetic instants.
    let mut cache = VictimCache::new();
    let t0 = Instant::now();
    assert_eq!(
        decide_action_signal(TriggerLevel::Soft, vid, &cache, 10.0, t0),
        Some(ActionDecision::SendSignal(oxihang::sys::os::Signal::Term))
    );
    cache.record_soft(vid, "hog".to_owned(), t0);
    assert!(matches!(
        decide_action_signal(
            TriggerLevel::Soft,
            vid,
            &cache,
            10.0,
            t0 + Duration::from_secs(5)
        ),
        Some(ActionDecision::WaitSoftExit { .. })
    ));
    assert_eq!(
        decide_action_signal(
            TriggerLevel::Soft,
            vid,
            &cache,
            10.0,
            t0 + Duration::from_secs(12)
        ),
        Some(ActionDecision::SendSignal(oxihang::sys::os::Signal::Kill))
    );
    assert_eq!(check_victim_state(&sys_root, vid), VictimState::Alive);

    // Run full dry_run corrective action against mock SysRoot.
    let mut dry_cache = VictimCache::new();
    let mut mem_reader = MemInfoReader::new(&sys_root).expect("mem reader");
    let mut psi_reader = PsiReader::new(root.base.join("proc/pressure/memory"));
    let mut mon_state = MonitorState::new(t0);
    let mut stats = ActionStats::new();
    let logger = Logger::new();

    let mem = mem_reader.read().expect("mem");
    let eval = mon_state.evaluate(t0, &config, mem, 0, None, false);
    assert_eq!(eval.level, TriggerLevel::Soft);

    let runner = CommandRunner::new();
    let mut notifier = Notifier::new();
    let dry_start = Instant::now();
    apply_corrective_action(
        &sys_root,
        &config,
        &mut mem_reader,
        &mut psi_reader,
        false,
        &mut mon_state,
        &mut dry_cache,
        &mut stats,
        &logger,
        &eval,
        999,
        true,
        None,
        &runner,
        &mut notifier,
        t0,
    );

    assert_eq!(stats.get("[DRY-RUN] Would send SIGTERM to hog"), 1);
    assert_eq!(dry_cache.len(), 1);
    assert!(dry_start.elapsed() >= Duration::from_millis(80));

    let table = format_tasks_table(&sys_root, &config.scoring, ExtraTableInfo::CgroupV2, 999)
        .expect("tasks table");
    assert!(table.contains("hog"));
    assert!(table.contains("/user.slice"));
}

#[test]
fn cli_parser_and_logging_helpers() {
    assert_eq!(
        parse_args(Vec::<String>::new()),
        Err(CliError::MissingOptions)
    );
    assert_eq!(parse_args(vec!["-h".to_owned()]), Ok(CliAction::Help));
    assert_eq!(
        parse_args(vec!["--version".to_owned()]),
        Ok(CliAction::Version)
    );
    assert_eq!(
        parse_args(vec![
            "--check".to_owned(),
            "-c".to_owned(),
            "/etc/oxihang.conf".to_owned()
        ]),
        Ok(CliAction::Check {
            config_path: PathBuf::from("/etc/oxihang.conf")
        })
    );
    assert_eq!(
        parse_args(vec![
            "--config".to_owned(),
            "a.conf".to_owned(),
            "--monitor".to_owned(),
            "--dry-run".to_owned()
        ]),
        Ok(CliAction::Monitor {
            config_path: PathBuf::from("a.conf"),
            dry_run: true
        })
    );
    assert_eq!(
        parse_args(vec![
            "-c".to_owned(),
            "a.conf".to_owned(),
            "--check".to_owned(),
            "--dry-run".to_owned()
        ]),
        Err(CliError::DryRunWithoutMonitor)
    );
    assert_eq!(
        parse_args(vec!["-c".to_owned(), "--check".to_owned()]),
        Err(CliError::MissingConfigPath("-c".to_owned()))
    );
    assert_eq!(
        parse_args(vec![
            "-c".to_owned(),
            "a.conf".to_owned(),
            "--check".to_owned(),
            "--tasks".to_owned()
        ]),
        Err(CliError::ConflictingModes)
    );

    assert_eq!(
        parse_args(vec!["--config=a.conf".to_owned(), "--check".to_owned()]),
        Ok(CliAction::Check {
            config_path: PathBuf::from("a.conf")
        })
    );
    assert_eq!(
        parse_args(vec!["-ca.conf".to_owned(), "--tasks".to_owned()]),
        Ok(CliAction::Tasks {
            config_path: PathBuf::from("a.conf")
        })
    );
    assert_eq!(
        parse_args(vec!["--monitor".to_owned(), "--help".to_owned()]),
        Ok(CliAction::Help)
    );
    assert_eq!(
        parse_args(vec!["-c".to_owned(), "--help".to_owned()]),
        Ok(CliAction::Help)
    );
    assert_eq!(
        parse_args(vec!["-c".to_owned(), "".to_owned(), "--check".to_owned()]),
        Err(CliError::MissingConfigPath("-c".to_owned()))
    );
    assert_eq!(
        parse_args(vec![
            "-c".to_owned(),
            "--config=a.conf".to_owned(),
            "--check".to_owned(),
        ]),
        Err(CliError::MissingConfigPath("-c".to_owned()))
    );
    assert_eq!(
        parse_args(vec!["--help".to_owned(), "--unknown".to_owned()]),
        Ok(CliAction::Help)
    );
    assert_eq!(
        parse_args(vec!["--unknown".to_owned(), "--help".to_owned()]),
        Ok(CliAction::Help)
    );
    assert_eq!(
        parse_args(vec![
            "-c".to_owned(),
            "a.conf".to_owned(),
            "--monitor".to_owned(),
            "--dry-run".to_owned(),
            "--dry-run".to_owned(),
        ]),
        Err(CliError::DuplicateFlag("--dry-run".to_owned()))
    );
    {
        use std::ffi::{OsStr, OsString};
        use std::os::unix::ffi::OsStrExt;
        let raw_path = OsStr::from_bytes(b"/tmp/cfg\xff.conf");
        assert_eq!(
            parse_args(vec![
                OsString::from("-c"),
                raw_path.to_os_string(),
                OsString::from("--check"),
            ]),
            Ok(CliAction::Check {
                config_path: PathBuf::from(raw_path),
            })
        );
    }

    assert_eq!(format_duration(12.34), "12.3s");
    assert_eq!(format_duration(125.0), "2min 5s");
    assert_eq!(format_duration(3661.0), "1h 1min 1s");
    assert_eq!(format_duration(90061.0), "1d 1h 1min 1s");
}

#[test]
fn tasks_table_shows_swapped_victims_and_aligns_large_vmsize() {
    let root = TestRoot::new("tasks_align");
    let config = parse_config_str(DESKTOP_CONFIG_FIXTURE, MEM_TOTAL_16G_KIB).expect("config");

    // Swapped-out process (VmRSS = 0, VmSwap = 500 MiB) with positive oom_score must appear.
    root.write(
        "proc/110/status",
        "Name:\tswap-hog\nState:\tS\nPPid:\t1\nUid:\t1000\t1000\t1000\t1000\nGid:\t1000\t1000\t1000\t1000\nVmSize:\t524288 kB\nVmRSS:\t0 kB\nVmSwap:\t512000 kB\n",
    );
    root.write("proc/110/oom_score", "300\n");
    root.write("proc/110/oom_score_adj", "0\n");
    root.write("proc/110/cgroup", "0::/user.slice\n");

    // >= 1 TiB virtual memory process (7-digit VmSize MiB) must align every line equally.
    root.write(
        "proc/111/status",
        "Name:\telectron-app\nState:\tS\nPPid:\t1\nUid:\t1000\t1000\t1000\t1000\nGid:\t1000\t1000\t1000\t1000\nVmSize:\t1536000000 kB\nVmRSS:\t204800 kB\nVmSwap:\t0 kB\n",
    );
    root.write("proc/111/oom_score", "500\n");
    root.write("proc/111/oom_score_adj", "0\n");
    root.write("proc/111/cgroup", "0::/user.slice\n");

    let table = format_tasks_table(
        &root.sys_root(),
        &config.scoring,
        ExtraTableInfo::CgroupV2,
        999,
    )
    .expect("tasks table");
    assert!(table.contains("swap-hog"));
    assert!(table.contains("electron-app"));
    let pipe_lines: Vec<&str> = table
        .lines()
        .filter(|l| l.starts_with('#') && !l.starts_with("##"))
        .collect();
    assert!(pipe_lines.len() >= 4);
    let extra_offsets: Vec<usize> = pipe_lines
        .iter()
        .map(|l| {
            l.find("CGroup_v2")
                .or_else(|| l.find("---------------  ---"))
                .or_else(|| l.find("/user.slice"))
                .unwrap()
        })
        .collect();
    // Compare header CGroup_v2 offset with row /user.slice offset cleanly.
    assert_eq!(extra_offsets[0], extra_offsets[2]);
    assert_eq!(extra_offsets[0], extra_offsets[3]);
}

#[test]
fn swap_mib_threshold_triggers_accurately() {
    let swap_mib_conf = DESKTOP_CONFIG_FIXTURE
        .replace(
            "soft_threshold_min_swap = 10 %",
            "soft_threshold_min_swap = 500 M",
        )
        .replace(
            "hard_threshold_min_swap = 4 %",
            "hard_threshold_min_swap = 100 M",
        );
    let config = parse_config_str(&swap_mib_conf, MEM_TOTAL_16G_KIB).expect("config");

    let t0 = Instant::now();
    let mut state = MonitorState::new(t0);

    // 600_000 KiB (~586 MiB) is above soft 500 MiB -> should NOT trigger Soft.
    let mem_above = MemorySnapshot {
        mem_total_kib: MEM_TOTAL_16G_KIB,
        mem_available_kib: 600_000, // <= 5% mem (838_861 KiB)
        swap_total_kib: 10_000_000,
        swap_free_kib: 600_000,
        ..Default::default()
    };
    let eval_above = state.evaluate(t0, &config, mem_above, 0, None, false);
    assert_eq!(eval_above.level, TriggerLevel::None);

    // 500_000 KiB (~488 MiB) is <= 500 MiB (512_000 KiB) -> MUST trigger Soft.
    let mem_below = MemorySnapshot {
        swap_free_kib: 500_000,
        ..mem_above
    };
    let eval_below = state.evaluate(t0, &config, mem_below, 0, None, false);
    assert_eq!(eval_below.level, TriggerLevel::Soft);
}

#[test]
fn parses_shipped_desktop_config() {
    let config_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("config/oxihang-desktop.conf");
    let config = parse_config_file(&config_path, MEM_TOTAL_16G_KIB).expect("parse desktop config");
    assert!(config.kmsg.check_kmsg);
    assert!(config.psi.checking_enabled);
    assert!(config.notify.post_action_gui_notifications);
    assert!(config.notify.low_memory_warnings_enabled);
    assert!(!config.scoring.rules.is_empty());
}

#[test]
fn kmsg_parses_all_oom_events_and_tracks_post_oom_delay() {
    let oom_kill = "3,591,248095206,-;Out of memory: Killed process 9277 (tail) total-vm:783724kB";
    let parsed_kill = parse_kmsg_line(oom_kill).expect("parse OutOfMemoryKill");
    assert_eq!(parsed_kill.event, KmsgOomEvent::OutOfMemoryKill);
    assert_eq!(parsed_kill.timestamp_us, 248_095_206);

    let reaper =
        "6,2929028,54036119432,-;oom_reaper: reaped process 15512 (tail), now anon-rss:0kB";
    assert_eq!(
        parse_kmsg_line(reaper).expect("parse OomReaper").event,
        KmsgOomEvent::OomReaper
    );

    let cg_oom = "6,2928994,54035940084,-;Tasks in /user.slice are going to be killed due to memory.oom.group set";
    assert_eq!(
        parse_kmsg_line(cg_oom)
            .expect("parse CgroupOomGroupKill")
            .event,
        KmsgOomEvent::CgroupOomGroupKill
    );

    let invoked = "4,2928853,54035939870,-;tail invoked oom-killer: gfp_mask=0x100cca, order=0";
    assert_eq!(
        parse_kmsg_line(invoked)
            .expect("parse InvokedOomKiller")
            .event,
        KmsgOomEvent::InvokedOomKiller
    );

    assert_eq!(
        parse_kmsg_line("6,1,100,-;usb 1-1: new high-speed USB device"),
        None
    );

    let base = Instant::now();
    let state = KmsgState::new(base);
    assert!(state.is_post_oom_delay_exceeded(base, 1.0));
    assert_eq!(state.last_action_instant(), None);

    // OomReaper updates last_action_instant without setting post-OOM delay.
    state.record_event(KmsgOomEvent::OomReaper, 500_000_000);
    assert!(state.last_action_instant().is_some());
    assert!(state.is_post_oom_delay_exceeded(base + Duration::from_millis(600), 1.0));

    // InvokedOomKiller enforces post-OOM delay and increments drained count.
    state.record_event(KmsgOomEvent::InvokedOomKiller, 1_000_000_000);
    assert!(!state.is_post_oom_delay_exceeded(base + Duration::from_millis(1500), 1.0));
    assert!(state.is_post_oom_delay_exceeded(base + Duration::from_millis(2100), 1.0));

    let delta = state.drain_event_counts();
    assert_eq!(delta.oom_reaper, 1);
    assert_eq!(delta.invoked_oom, 1);
    assert_eq!(delta.oom_kill, 0);
}

#[test]
fn exec_splits_quotes_prevents_injection_and_enforces_timeouts() {
    assert_eq!(
        split_command_args("systemctl restart 'my svc' \"arg\\$1\" \\\"x\\\" \"\"").unwrap(),
        vec!["systemctl", "restart", "my svc", "arg$1", "\"x\"", ""]
    );
    assert!(matches!(
        split_command_args("   "),
        Err(ExecError::EmptyCommand)
    ));
    assert!(matches!(
        split_command_args("\"\""),
        Err(ExecError::EmptyExecutable)
    ));
    assert!(matches!(
        split_command_args("echo 'unclosed"),
        Err(ExecError::UnclosedQuote)
    ));
    assert!(matches!(
        split_command_args("echo trailing\\"),
        Err(ExecError::TrailingEscape)
    ));

    // Hostile process name with shell metacharacters, spaces, and $SERVICE is NOT re-expanded.
    let expanded = expand_template_args(
        "notify-helper --pid=$PID --name $NAME --lit '$PID' --esc \"\\$PID\" --unit $SERVICE",
        4242,
        "$SERVICE evil; rm -rf /",
        "foo.service",
    )
    .expect("expand");
    assert_eq!(
        expanded,
        vec![
            "notify-helper",
            "--pid=4242",
            "--name",
            "$SERVICE evil; rm -rf /",
            "--lit",
            "$PID",
            "--esc",
            "$PID",
            "--unit",
            "foo.service"
        ]
    );

    assert!(matches!(
        expand_template_args("systemctl restart $SERVICE", 1, "foo", ""),
        Err(ExecError::MissingService)
    ));

    assert_eq!(
        extract_service_name("", "/system.slice/nginx.service/app"),
        "nginx.service"
    );
    assert_eq!(
        extract_service_name(
            "/user.slice/app.scope",
            "/system.slice/fallback.service/sub"
        ),
        "fallback.service"
    );
    assert_eq!(
        extract_service_name("/user.slice/foo.service", "/other.scope"),
        "foo.service"
    );
    assert_eq!(extract_service_name("", "/user.slice/.service"), "");
    assert_eq!(extract_service_name("", "/user.slice/app.scope"), "");

    let ok_cmd = vec!["true".to_owned()];
    assert_eq!(
        run_command_with_timeout(&ok_cmd, Duration::from_secs(2)).expect("run true"),
        CommandOutcome::Exited(Some(0))
    );

    // Spawn shell + child sleeper in process group and verify timeout kills the whole group cleanly.
    let slow_cmd = vec![
        "sh".to_owned(),
        "-c".to_owned(),
        "sleep 5 & wait".to_owned(),
    ];
    let start = Instant::now();
    let outcome =
        run_command_with_timeout(&slow_cmd, Duration::from_millis(150)).expect("run sleep");
    assert_eq!(outcome, CommandOutcome::TimedOut);
    assert!(start.elapsed() < Duration::from_secs(2));
}

#[test]
fn victim_lifecycle_zero_rss_cache_skip_and_soft_spawn_failure() {
    let root = TestRoot::new("victim_edge");
    let sys_root = root.sys_root();

    // Swapped-out processes with 0 RSS in S, D, T states must NOT be classified as Dead.
    for (pid, st) in [(201u32, 'S'), (202, 'D'), (203, 'T'), (204, 'R')] {
        root.write(
            &format!("proc/{pid}/stat"),
            &format!(
                "{pid} (swapped) {st} 1 {pid} {pid} 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 777 100 0"
            ),
        );
        root.write(&format!("proc/{pid}/statm"), "1000 0 0 0 0 0 0\n");
        let id = ProcessId {
            pid,
            starttime_ticks: 777,
        };
        assert_eq!(
            check_victim_state(&sys_root, id),
            VictimState::RunningZeroRss
        );
    }

    // Z -> Zombie, X -> Dead, mismatched starttime -> Dead.
    root.write(
        "proc/205/stat",
        "205 (z) Z 1 205 205 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 888 100 0",
    );
    assert_eq!(
        check_victim_state(
            &sys_root,
            ProcessId {
                pid: 205,
                starttime_ticks: 888
            }
        ),
        VictimState::Zombie
    );
    root.write(
        "proc/206/stat",
        "206 (x) X 1 206 206 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 888 100 0",
    );
    assert_eq!(
        check_victim_state(
            &sys_root,
            ProcessId {
                pid: 206,
                starttime_ticks: 888
            }
        ),
        VictimState::Dead
    );
    assert_eq!(
        check_victim_state(
            &sys_root,
            ProcessId {
                pid: 205,
                starttime_ticks: 999
            }
        ),
        VictimState::Dead
    );

    // Cached victim whose badness drops to 0 must NOT paralyze selecting another hog,
    // and failing soft-action template/spawn must record soft cache + return without fake notify.
    let cfg_str = DESKTOP_CONFIG_FIXTURE
        .replace(
            "@SOFT_ACTION_RE_NAME ^foo$ /// kill -USR1 $PID",
            "@SOFT_ACTION_RE_NAME ^hog$ /// systemctl restart $SERVICE",
        )
        .replace(
            "post_action_gui_notifications = True",
            "post_action_gui_notifications = False",
        );
    let config = parse_config_str(&cfg_str, MEM_TOTAL_16G_KIB).expect("config");

    root.write(
        "proc/300/stat",
        "300 (calm) S 1 300 300 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 111 100 0",
    );
    root.write("proc/300/statm", "100 10 0 0 0 0 0\n");
    root.write("proc/300/oom_score", "0\n");

    root.write(
        "proc/301/stat",
        "301 (hog) S 1 301 301 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 222 100 100",
    );
    root.write("proc/301/statm", "1000 500 0 0 0 0 0\n");
    root.write("proc/301/comm", "hog\n");
    root.write("proc/301/oom_score", "800\n");
    root.write("proc/301/oom_score_adj", "0\n");
    root.write(
        "proc/301/status",
        "Name:\thog\nState:\tS\nPPid:\t1\nUid:\t1000\t1000\t1000\t1000\nGid:\t1000\t1000\t1000\t1000\nVmSize:\t102400 kB\nVmRSS:\t51200 kB\nVmSwap:\t0 kB\n",
    );
    root.write("proc/301/cgroup", "0::/user.slice\n");
    root.write("proc/1/comm", "systemd\n");
    root.write("proc/uptime", "1000.00 2000.00\n");
    root.write(
        "proc/meminfo",
        "MemTotal:       16777216 kB\nMemFree:          100000 kB\nMemAvailable:     600000 kB\nSwapTotal:       2000000 kB\nSwapFree:         150000 kB\n",
    );

    let mut cache = VictimCache::new();
    let t0 = Instant::now();
    cache.record_soft(
        ProcessId {
            pid: 300,
            starttime_ticks: 111,
        },
        "calm".to_owned(),
        t0,
    );

    let mut mem_reader = MemInfoReader::new(&sys_root).expect("mem");
    let mut psi_reader = PsiReader::new(root.base.join("proc/pressure/memory"));
    let mut mon_state = MonitorState::new(t0);
    let mut stats = ActionStats::new();
    let logger = Logger::new();
    let mem = mem_reader.read().expect("mem read");
    let eval = mon_state.evaluate(t0, &config, mem, 0, None, false);
    let runner = CommandRunner::new();
    let mut notifier = Notifier::new();

    apply_corrective_action(
        &sys_root,
        &config,
        &mut mem_reader,
        &mut psi_reader,
        false,
        &mut mon_state,
        &mut cache,
        &mut stats,
        &logger,
        &eval,
        999,
        false,
        None,
        &runner,
        &mut notifier,
        t0,
    );

    // Must have skipped calm(300), selected hog(301), recorded invalid soft template AND cached 301 for escalation.
    assert_eq!(stats.get("Invalid soft action command"), 1);
    assert!(
        cache
            .get(&ProcessId {
                pid: 301,
                starttime_ticks: 222
            })
            .is_some()
    );
}

#[test]
fn monitor_psi_edge_cases_and_scorer_saturation() {
    let mut cfg_str = DESKTOP_CONFIG_FIXTURE.replace("debug_psi = False", "debug_psi = True");
    cfg_str = cfg_str.replace("psi_excess_duration = 30", "psi_excess_duration = 5");
    let config = parse_config_str(&cfg_str, MEM_TOTAL_16G_KIB).expect("config");

    let t0 = Instant::now();
    let mut state = MonitorState::new(t0);
    let psi = PsiSnapshot {
        some_avg10: 50.0,
        full_avg10: 50.0,
        ..Default::default()
    };
    let low_mem = MemorySnapshot {
        mem_total_kib: MEM_TOTAL_16G_KIB,
        mem_available_kib: MEM_TOTAL_16G_KIB / 25,
        swap_total_kib: 1_000_000,
        swap_free_kib: 500_000,
        ..Default::default()
    };

    // Startup has no blind window (last_action_at == None): after 6s sustained PSI, triggers immediately!
    let eval1 = state.evaluate(
        t0 + Duration::from_secs(1),
        &config,
        low_mem,
        0,
        Some(psi),
        true,
    );
    assert!(
        eval1
            .psi_debug_lines
            .iter()
            .any(|l| l.contains("ready: true"))
    );
    assert!(!eval1.psi_debug_lines.iter().any(|l| l.contains("-0.0s")));
    let eval2 = state.evaluate(
        t0 + Duration::from_secs(7),
        &config,
        low_mem,
        0,
        Some(psi),
        true,
    );
    assert_eq!(eval2.level, TriggerLevel::Soft);

    // Dropping swap_total to 0 must reset accumulated PSI timers cleanly.
    let no_swap = MemorySnapshot {
        swap_total_kib: 0,
        swap_free_kib: 0,
        ..low_mem
    };
    let _ = state.evaluate(
        t0 + Duration::from_secs(8),
        &config,
        no_swap,
        0,
        Some(psi),
        true,
    );
    assert_eq!(state.psi_soft_duration_secs(), None);
    assert_eq!(state.psi_hard_duration_secs(), None);

    // Zram adaptive sleep uses configured soft_max_zram (55% = 9_227_469 KiB) instead of 80%.
    let abundant_ram_high_zram = MemorySnapshot {
        mem_total_kib: MEM_TOTAL_16G_KIB,
        mem_available_kib: MEM_TOTAL_16G_KIB,
        swap_total_kib: 10_000_000,
        swap_free_kib: 10_000_000,
        ..Default::default()
    };
    let zram_at_55_pct = (MEM_TOTAL_16G_KIB as f64 * 0.55) as u64;
    let sleep_at_limit = compute_sleep_duration(&config, &abundant_ram_high_zram, zram_at_55_pct);
    assert!(sleep_at_limit < Duration::from_secs(3));

    // Reject negative or NaN PSI values.
    assert!(
        parse_psi_str("some avg10=NaN avg60=1 avg300=1\nfull avg10=1 avg60=1 avg300=1\n").is_err()
    );
    assert!(
        parse_psi_str("some avg10=-1.0 avg60=1 avg300=1\nfull avg10=1 avg60=1 avg300=1\n").is_err()
    );

    // Huge badness adjustments saturate instead of wrapping/overflowing i32.
    let root = TestRoot::new("scorer_sat");
    root.write("proc/77/oom_score", "500\n");
    root.write("proc/77/oom_score_adj", "0\n");
    root.write("proc/77/comm", "huge\n");
    let scoring = ScoringConfig {
        ignore_positive_oom_score_adj: false,
        rules: vec![
            BadnessRule {
                field: BadnessField::Name,
                adjustment: i32::MAX,
                raw_pattern: "^huge$".to_owned(),
                regex: regex::Regex::new("^huge$").expect("regex"),
            },
            BadnessRule {
                field: BadnessField::Name,
                adjustment: 1000,
                raw_pattern: "^huge$".to_owned(),
                regex: regex::Regex::new("^huge$").expect("regex"),
            },
        ],
    };
    let scored = score_process(&root.sys_root(), 77, None, &scoring, 999).expect("scored");
    assert_eq!(scored.badness, i32::MAX);
}

fn read_test_line(stream: &mut UnixStream) -> String {
    let mut bytes = Vec::new();
    let mut b = [0u8; 1];
    loop {
        stream.read_exact(&mut b).expect("read sasl byte");
        if b[0] == b'\n' {
            if bytes.last() == Some(&b'\r') {
                bytes.pop();
            }
            return String::from_utf8(bytes).expect("utf8 sasl");
        }
        if b[0] != 0 {
            bytes.push(b[0]);
        }
    }
}

fn mock_pad_8(buf: &mut Vec<u8>) {
    let rem = buf.len() % 8;
    if rem != 0 {
        buf.resize(buf.len() + (8 - rem), 0);
    }
}

fn mock_dbus_signal(serial: u32) -> Vec<u8> {
    let mut buf = vec![b'l', 4, 0, 1];
    buf.extend_from_slice(&0u32.to_le_bytes());
    buf.extend_from_slice(&serial.to_le_bytes());
    buf.extend_from_slice(&0u32.to_le_bytes());
    buf
}

fn mock_dbus_reply(serial: u32, reply_serial: u32, body: &[u8]) -> Vec<u8> {
    let mut buf = vec![b'l', 2, 0, 1];
    buf.extend_from_slice(&(body.len() as u32).to_le_bytes());
    buf.extend_from_slice(&serial.to_le_bytes());
    buf.extend_from_slice(&0u32.to_le_bytes());
    // Header field 5 (REPLY_SERIAL) variant 'u'
    buf.extend_from_slice(&[5, 1, b'u', 0]);
    buf.extend_from_slice(&reply_serial.to_le_bytes());
    let fields_len = (buf.len() - 16) as u32;
    buf[12..16].copy_from_slice(&fields_len.to_le_bytes());
    mock_pad_8(&mut buf);
    buf.extend_from_slice(body);
    buf
}

fn mock_dbus_error(serial: u32, reply_serial: u32, error_name: &str, detail: &str) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&(detail.len() as u32).to_le_bytes());
    body.extend_from_slice(detail.as_bytes());
    body.push(0);

    let mut buf = vec![b'l', 3, 0, 1];
    buf.extend_from_slice(&(body.len() as u32).to_le_bytes());
    buf.extend_from_slice(&serial.to_le_bytes());
    buf.extend_from_slice(&0u32.to_le_bytes());

    buf.extend_from_slice(&[5, 1, b'u', 0]);
    buf.extend_from_slice(&reply_serial.to_le_bytes());
    mock_pad_8(&mut buf);
    buf.extend_from_slice(&[4, 1, b's', 0]);
    let pad_before_str = (4 - (buf.len() % 4)) % 4;
    buf.resize(buf.len() + pad_before_str, 0);
    buf.extend_from_slice(&(error_name.len() as u32).to_le_bytes());
    buf.extend_from_slice(error_name.as_bytes());
    buf.push(0);

    let fields_len = (buf.len() - 16) as u32;
    buf[12..16].copy_from_slice(&fields_len.to_le_bytes());
    mock_pad_8(&mut buf);
    buf.extend_from_slice(&body);
    buf
}

#[test]
fn dbus_wire_alignment_and_mock_server_roundtrip() {
    let hello = encode_hello(1);
    let hello_fields_len =
        u32::from_le_bytes([hello[12], hello[13], hello[14], hello[15]]) as usize;
    assert_eq!(hello.len(), 16 + ((hello_fields_len + 7) & !7));
    assert_eq!(hello.len() % 8, 0);

    // Choose body string lengths so empty `a{sv}` length ends unaligned to 8 bytes (mod 8 == 4),
    // verifying mandatory 8-byte padding before expire_timeout: i32.
    let payload = NotificationPayload {
        app_name: "oxihang",
        icon: "dialog-warning",
        summary: "Test",
        body: "Body!",
        expire_timeout_ms: -1,
    };
    let notify = encode_notify(2, &payload);
    let notify_fields_len =
        u32::from_le_bytes([notify[12], notify[13], notify[14], notify[15]]) as usize;
    let body_start = 16 + ((notify_fields_len + 7) & !7);
    assert_eq!(body_start % 8, 0);
    assert_eq!(&notify[notify.len() - 4..], &(-1i32).to_le_bytes());
    assert_eq!((notify.len() - 4) % 8, 0);

    let root = TestRoot::new("dbus_mock");
    let sock_path = root.base.join("mock_bus.sock");
    let listener = UnixListener::bind(&sock_path).expect("bind mock socket");

    // 1. Successful Hello (with preceding Signal) + Notify returning ID 42.
    let server_ok = thread::spawn(move || {
        let (mut conn, _) = listener.accept().expect("accept 1");
        let auth_line = read_test_line(&mut conn);
        assert!(auth_line.starts_with("AUTH EXTERNAL "));
        conn.write_all(b"OK deadbeef\r\n").unwrap();
        assert_eq!(read_test_line(&mut conn), "BEGIN");

        let hello_in = read_message(&mut conn).expect("read Hello");
        assert_eq!(hello_in.msg_type, 1);
        // Send unrelated SIGNAL first to ensure wait_for_reply skips it cleanly.
        conn.write_all(&mock_dbus_signal(10)).unwrap();
        let mut hello_body = Vec::new();
        hello_body.extend_from_slice(&5u32.to_le_bytes());
        hello_body.extend_from_slice(b":1.99\0");
        conn.write_all(&mock_dbus_reply(11, 1, &hello_body))
            .unwrap();

        let notify_in = read_message(&mut conn).expect("read Notify");
        assert_eq!(notify_in.msg_type, 1);
        conn.write_all(&mock_dbus_reply(12, 2, &42u32.to_le_bytes()))
            .unwrap();

        // 2. Remote error response on second connection.
        let (mut conn2, _) = listener.accept().expect("accept 2");
        let _ = read_test_line(&mut conn2);
        conn2.write_all(b"OK deadbeef\r\n").unwrap();
        let _ = read_test_line(&mut conn2);
        let _ = read_message(&mut conn2).unwrap();
        let mut hello_body2 = Vec::new();
        hello_body2.extend_from_slice(&5u32.to_le_bytes());
        hello_body2.extend_from_slice(b":1.98\0");
        conn2
            .write_all(&mock_dbus_reply(20, 1, &hello_body2))
            .unwrap();
        let _ = read_message(&mut conn2).unwrap();
        conn2
            .write_all(&mock_dbus_error(
                21,
                2,
                "org.freedesktop.Notifications.Error",
                "daemon unavailable",
            ))
            .unwrap();
    });

    let test_uid = effective_uid();
    let sock_addr = DbusAddress::Path(sock_path.clone());
    let id = send_dbus_notification(&sock_addr, test_uid, &payload, Duration::from_secs(2))
        .expect("notify succeeds");
    assert_eq!(id, 42);

    let err = send_dbus_notification(&sock_addr, test_uid, &payload, Duration::from_secs(2))
        .expect_err("second call returns remote error");
    assert!(matches!(
        err,
        DbusError::RemoteError { ref name, ref detail }
            if name == "org.freedesktop.Notifications.Error" && detail == "daemon unavailable"
    ));

    server_ok.join().expect("server thread finished");
}

#[test]
fn dbus_live_hello_handshake_when_session_bus_present() {
    let uid = effective_uid();
    let address = std::env::var("DBUS_SESSION_BUS_ADDRESS")
        .ok()
        .and_then(|addr| parse_unix_dbus_address(&addr))
        .filter(|addr| match addr {
            DbusAddress::Path(path) => is_valid_session_socket(path, uid),
            DbusAddress::Abstract(_) => true,
        })
        .or_else(|| {
            let p = PathBuf::from(format!("/run/user/{uid}/bus"));
            is_valid_session_socket(&p, uid).then_some(DbusAddress::Path(p))
        });

    if let Some(addr) = address {
        ping_dbus_hello(&addr, uid, Duration::from_secs(2))
            .expect("live session bus Hello handshake should succeed");
    }
}

#[test]
fn notify_discovers_wayland_and_x11_sessions_and_formats_messages() {
    assert_eq!(
        parse_unix_dbus_address("tcp:host=localhost;unix:path=/run/user/1000/bus,guid=abc"),
        Some(DbusAddress::Path(PathBuf::from("/run/user/1000/bus")))
    );
    assert_eq!(
        parse_unix_dbus_address("unix:path=/tmp/my%20bus/caf%c3%a9"),
        Some(DbusAddress::Path(PathBuf::from("/tmp/my bus/café")))
    );
    assert_eq!(
        parse_unix_dbus_address("unix:abstract=/tmp/dbus-test123"),
        Some(DbusAddress::Abstract(b"/tmp/dbus-test123".to_vec()))
    );

    let root = TestRoot::new("notify_sessions");
    // Multiple processes for uid 1000 must cap to 1 session preferring /run/user/1000/bus.
    root.write(
        "proc/100/environ",
        "HOME=/home/alice\0WAYLAND_DISPLAY=wayland-1\0DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/evil\0",
    );
    root.write(
        "proc/100/status",
        "Name:\tevil\nState:\tS\nPPid:\t1\nUid:\t1000\t1000\t1000\t1000\nGid:\t100\t100\t100\t100\n",
    );
    // Pure Wayland session (no DISPLAY), Fedora Atomic /var/home allowed.
    root.write(
        "proc/101/environ",
        "HOME=/var/home/alice\0WAYLAND_DISPLAY=wayland-1\0DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus,guid=123\0",
    );
    root.write(
        "proc/101/status",
        "Name:\tniri\nState:\tS\nPPid:\t1\nUid:\t1000\t1000\t1000\t1000\nGid:\t100\t100\t100\t100\n",
    );

    // X11 session.
    root.write(
        "proc/102/environ",
        "HOME=/home/bob\0DISPLAY=:0.0\0DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1001/bus\0",
    );
    root.write(
        "proc/102/status",
        "Name:\txterm\nState:\tS\nPPid:\t1\nUid:\t1001\t1001\t1001\t1001\nGid:\t101\t101\t101\t101\n",
    );

    // Display manager (HOME=/var/lib/gdm) and root (Uid 0) must be skipped.
    root.write(
        "proc/103/environ",
        "HOME=/var/lib/gdm\0WAYLAND_DISPLAY=wayland-0\0DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/120/bus\0",
    );
    root.write(
        "proc/103/status",
        "Name:\tgnome-shell\nState:\tS\nPPid:\t1\nUid:\t120\t120\t120\t120\nGid:\t120\t120\t120\t120\n",
    );
    root.write(
        "proc/104/environ",
        "HOME=/root\0DISPLAY=:0\0DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/0/bus\0",
    );
    root.write(
        "proc/104/status",
        "Name:\troot-gui\nState:\tS\nPPid:\t1\nUid:\t0\t0\t0\t0\nGid:\t0\t0\t0\t0\n",
    );

    let sessions = discover_sessions(&root.sys_root(), 0);
    assert_eq!(
        sessions,
        vec![
            DesktopSession {
                uid: 1000,
                gid: 100,
                address: DbusAddress::Path(PathBuf::from("/run/user/1000/bus")),
            },
            DesktopSession {
                uid: 1001,
                gid: 101,
                address: DbusAddress::Path(PathBuf::from("/run/user/1001/bus")),
            },
        ]
    );

    // Socket validation rejects regular files and mismatched UIDs.
    root.write("regular_file", "not a socket");
    assert!(!is_valid_session_socket(
        &root.base.join("regular_file"),
        effective_uid()
    ));

    let (title, body) = format_signal_notification(Signal::Kill, 42, "a&b<c>", false);
    assert_eq!(title, "System hang prevention");
    assert!(body.contains("Killing"));
    assert!(body.contains("a&amp;b&lt;c&gt;"));

    let (_, hidden_body) =
        format_custom_action_notification(42, "foo", "systemctl restart x", true);
    assert_eq!(hidden_body, "Corrective action applied");

    let (_, warn_body) = format_low_memory_warning(&MemorySnapshot {
        mem_total_kib: 1000,
        shmem_kib: 700,
        ..Default::default()
    });
    assert!(warn_body.contains("Clear tmpfs! Shmem: 70%"));
}

#[test]
fn dbus_security_hardening_and_credential_checks() {
    // Rejects u32::MAX UID/GID (prevents silent no-op staying root).
    let err = set_thread_credentials(u32::MAX, 1000).expect_err("u32::MAX must fail");
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);

    // Rejects oversized (>64 KiB) incoming D-Bus message frame before allocating.
    let mut big_hdr = vec![b'l', 2, 0, 1];
    big_hdr.extend_from_slice(&(100_000u32).to_le_bytes());
    big_hdr.extend_from_slice(&1u32.to_le_bytes());
    big_hdr.extend_from_slice(&0u32.to_le_bytes());
    assert!(matches!(
        read_message(&mut big_hdr.as_slice()),
        Err(DbusError::Protocol("D-Bus message exceeds size limit"))
    ));

    // Rejects malformed string length that overflows offset arithmetic.
    let mut bad_fields = Vec::new();
    bad_fields.extend_from_slice(&[b'l', 2, 0, 1]);
    bad_fields.extend_from_slice(&0u32.to_le_bytes());
    bad_fields.extend_from_slice(&1u32.to_le_bytes());
    bad_fields.extend_from_slice(&12u32.to_le_bytes());
    bad_fields.extend_from_slice(&[4, 1, b's', 0]);
    bad_fields.extend_from_slice(&u32::MAX.to_le_bytes());
    bad_fields.extend_from_slice(&[b'x', 0, 0, 0, 0, 0, 0, 0]);
    assert!(matches!(
        read_message(&mut bad_fields.as_slice()),
        Err(DbusError::Protocol(_))
    ));

    // Slow-drip server hits overall deadline instead of hanging forever; SO_PEERCRED rejects mismatch.
    let root = TestRoot::new("dbus_sec");
    let sock_path = root.base.join("sec.sock");
    let listener = UnixListener::bind(&sock_path).expect("bind sec socket");

    let drip_server = thread::spawn(move || {
        // Connection 1: rejected before SASL if expected UID mismatches peer UID.
        let (_conn_peercred, _) = listener.accept().expect("accept 1");

        // Connection 2: completes SASL, then drips bytes slower than deadline.
        let (mut conn_slow, _) = listener.accept().expect("accept 2");
        let _ = read_test_line(&mut conn_slow);
        let _ = conn_slow.write_all(b"OK deadbeef\r\n");
        let _ = read_test_line(&mut conn_slow);
        let _ = read_message(&mut conn_slow);
        for _ in 0..8 {
            thread::sleep(Duration::from_millis(35));
            if conn_slow.write_all(b"l").is_err() {
                break;
            }
        }
    });

    let addr = DbusAddress::Path(sock_path);
    let uid = effective_uid();
    let payload = NotificationPayload {
        app_name: "oxihang",
        icon: "dialog-warning",
        summary: "Test",
        body: "Body",
        expire_timeout_ms: -1,
    };

    let peer_err = send_dbus_notification(&addr, uid ^ 1, &payload, Duration::from_millis(500))
        .expect_err("peer UID mismatch must error");
    assert!(matches!(peer_err, DbusError::PeerUidMismatch { .. }));

    let start = Instant::now();
    let slow_err = ping_dbus_hello(&addr, uid, Duration::from_millis(120))
        .expect_err("slow drip must time out against deadline");
    assert!(matches!(slow_err, DbusError::Io(ref e) if e.kind() == std::io::ErrorKind::TimedOut));
    assert!(start.elapsed() < Duration::from_millis(600));

    drip_server.join().expect("sec server finished");

    // Abstract Unix socket D-Bus handshake works cleanly.
    use std::os::linux::net::SocketAddrExt;
    use std::os::unix::net::SocketAddr;
    let abs_name = format!("oxihang-test-{}-{}", std::process::id(), uid).into_bytes();
    let abs_sock_addr = SocketAddr::from_abstract_name(&abs_name).expect("abstract socket addr");
    let abs_listener = UnixListener::bind_addr(&abs_sock_addr).expect("bind abstract socket");
    let abs_server = thread::spawn(move || {
        let (mut conn, _) = abs_listener.accept().expect("accept abstract");
        let _ = read_test_line(&mut conn);
        conn.write_all(b"OK deadbeef\r\n").unwrap();
        let _ = read_test_line(&mut conn);
        let _ = read_message(&mut conn).unwrap();
        let mut body = Vec::new();
        body.extend_from_slice(&5u32.to_le_bytes());
        body.extend_from_slice(b":1.77\0");
        conn.write_all(&mock_dbus_reply(1, 1, &body)).unwrap();
    });

    ping_dbus_hello(
        &DbusAddress::Abstract(abs_name),
        uid,
        Duration::from_secs(2),
    )
    .expect("abstract socket Hello handshake succeeds");
    abs_server.join().expect("abs server finished");
}

#[test]
fn connect_timeout_procfs_bounds_cache_expiry_and_sanitization() {
    // 1. AF_UNIX full-backlog connect hits deadline instead of hanging forever.
    let root = TestRoot::new("hardening");
    let backlog_path = root.base.join("backlog.sock");
    {
        use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
        use std::os::unix::ffi::OsStrExt;
        let path_bytes = backlog_path.as_os_str().as_bytes();
        // SAFETY: bind + listen(1) socket strictly for local backlog timeout regression test.
        let (listener_fd, addr, addrlen) = unsafe {
            let raw = libc::socket(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0);
            assert!(raw >= 0);
            let fd = OwnedFd::from_raw_fd(raw);
            let mut addr: libc::sockaddr_un = std::mem::zeroed();
            addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
            std::ptr::copy_nonoverlapping(
                path_bytes.as_ptr(),
                addr.sun_path.as_mut_ptr().cast::<u8>(),
                path_bytes.len(),
            );
            let addrlen = (std::mem::offset_of!(libc::sockaddr_un, sun_path) + path_bytes.len() + 1)
                as libc::socklen_t;
            assert_eq!(
                libc::bind(fd.as_raw_fd(), (&raw const addr).cast(), addrlen),
                0
            );
            assert_eq!(libc::listen(fd.as_raw_fd(), 1), 0);
            (fd, addr, addrlen)
        };

        let mut _holders: Vec<OwnedFd> = Vec::new();
        let mut backlog_full = false;
        for _ in 0..32 {
            // SAFETY: open non-blocking AF_UNIX client sockets to fill the listen(1) backlog safely.
            let raw = unsafe {
                libc::socket(
                    libc::AF_UNIX,
                    libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                    0,
                )
            };
            assert!(raw >= 0);
            // SAFETY: `raw >= 0` is a freshly created socket FD.
            let fd = unsafe { OwnedFd::from_raw_fd(raw) };
            // SAFETY: `addr` and `addrlen` match the bound local listener socket.
            let rc = unsafe { libc::connect(fd.as_raw_fd(), (&raw const addr).cast(), addrlen) };
            if rc == 0 {
                _holders.push(fd);
            } else {
                let err = std::io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::EAGAIN) {
                    backlog_full = true;
                    break;
                }
                panic!("unexpected connect setup error: {err}");
            }
        }
        assert!(
            backlog_full,
            "listen(1) queue should fill within 32 sockets"
        );

        let start = Instant::now();
        let err = ping_dbus_hello(
            &DbusAddress::Path(backlog_path.clone()),
            effective_uid(),
            Duration::from_millis(120),
        )
        .expect_err("full backlog connect must time out");
        assert!(
            matches!(err, DbusError::Io(ref e) if e.kind() == std::io::ErrorKind::TimedOut),
            "unexpected error: {err:?}"
        );
        assert!(start.elapsed() < Duration::from_millis(600));
        drop(_holders);
        drop(listener_fd);
    }

    // 2. Bounded procfs cmdline/environ reads (capped at 256 KiB) + :name=systemd: priority.
    let huge_cmdline = "A".repeat(400_000);
    root.write("proc/444/cmdline", &huge_cmdline);
    root.write("proc/444/environ", &huge_cmdline);
    let cmd = read_cmdline(&root.sys_root(), 444)
        .expect("cmdline")
        .expect("some");
    let env = read_environ(&root.sys_root(), 444)
        .expect("environ")
        .expect("some");
    assert_eq!(cmd.len(), 256 * 1024);
    assert_eq!(env.len(), 256 * 1024);

    let cg = parse_cgroups_text(
        "2:name=systemd:/system.slice/foo.service\n3:name=elogind:/session-1\n0::/user.slice\n",
    );
    assert_eq!(cg.v1, "/system.slice/foo.service");
    assert_eq!(cg.v2, "/user.slice");

    // 3. Control chars & ANSI escapes are sanitized in terminal/log outputs and `--tasks`.
    assert_eq!(
        sanitize_terminal_text("bad\n# FAKE\r\t\x1b[31mred"),
        "bad # FAKE  ?[31mred"
    );
    let task_cfg = parse_config_str(DESKTOP_CONFIG_FIXTURE, MEM_TOTAL_16G_KIB).expect("config");
    root.write(
        "proc/445/status",
        "Name:\ttricky\x1b[31m\nState:\tS\nPPid:\t1\nUid:\t1000\t1000\t1000\t1000\nGid:\t1000\t1000\t1000\t1000\nVmSize:\t1024 kB\nVmRSS:\t1024 kB\nVmSwap:\t0 kB\n",
    );
    root.write("proc/445/oom_score", "10\n");
    root.write("proc/445/oom_score_adj", "0\n");
    root.write("proc/445/cmdline", "prog\0arg\n# SPOOF\r\x1b[31m\0");
    let sanitized_table = format_tasks_table(
        &root.sys_root(),
        &task_cfg.scoring,
        ExtraTableInfo::Cmdline,
        999,
    )
    .expect("tasks table");
    assert!(!sanitized_table.contains('\x1b'));
    assert!(!sanitized_table.contains("\n# SPOOF"));

    // 4. Worker thread signal masking is reset in child processes via pre_exec.
    let handle = spawn_signal_masked_thread("masked-test".to_owned(), 256 * 1024, || {
        let outcome = run_command_with_timeout(
            &["sh".to_owned(), "-c".to_owned(), "kill -TERM $$".to_owned()],
            Duration::from_secs(2),
        )
        .expect("run child");
        assert_eq!(outcome, CommandOutcome::Exited(None));
    })
    .expect("spawn masked thread");
    handle.join().expect("masked thread joined");

    // 5. VictimCache expires surviving entries after max_age_secs.
    let mut cache = VictimCache::new();
    let t0 = Instant::now();
    let vid = ProcessId {
        pid: 888,
        starttime_ticks: 99,
    };
    cache.record_soft(vid, "survivor".to_owned(), t0);
    let logger = Logger::new();
    cache.expire_stale(t0 + Duration::from_secs(10), 25.0, &logger);
    assert_eq!(cache.len(), 1);
    cache.expire_stale(t0 + Duration::from_secs(30), 25.0, &logger);
    assert!(cache.is_empty());

    // 6. encode_notify sanitizes interior NUL bytes in wire strings.
    let nul_payload = NotificationPayload {
        app_name: "oxihang",
        icon: "dialog-warning",
        summary: "a\0b",
        body: "c\0d",
        expire_timeout_ms: -1,
    };
    let wire = encode_notify(7, &nul_payload);
    assert!(wire.windows(3).any(|w| w == b"a b"));
    assert!(wire.windows(3).any(|w| w == b"c d"));
}

#[test]
fn threshold_formatting_cli_duplicates_scorer_fallback_and_readonly_kmsg() {
    // 1. Huge scientific float thresholds format concisely using raw input.
    let huge_swap_cfg = DESKTOP_CONFIG_FIXTURE.replace(
        "hard_threshold_min_swap = 4 %",
        "hard_threshold_min_swap = 1e308 %",
    );
    let swap_err = parse_config_str(&huge_swap_cfg, MEM_TOTAL_16G_KIB)
        .expect_err("1e308 % swap must fail")
        .to_string();
    assert!(
        swap_err.contains("'1e308 %' must be in [0; 100]%"),
        "{swap_err}"
    );
    assert!(swap_err.len() < 120, "{swap_err}");

    let huge_mem_cfg = DESKTOP_CONFIG_FIXTURE.replace(
        "hard_threshold_min_mem = 2 %",
        "hard_threshold_min_mem = 1e308 %",
    );
    let mem_err = parse_config_str(&huge_mem_cfg, MEM_TOTAL_16G_KIB)
        .expect_err("1e308 % mem must fail")
        .to_string();
    assert!(
        mem_err.contains("'1e308 %' must be in [0; 50]%"),
        "{mem_err}"
    );
    assert!(mem_err.len() < 120, "{mem_err}");

    // 2. Boundary near-miss mem thresholds show unrounded input rather than rounded 10.0%.
    let unrounded_cfg = DESKTOP_CONFIG_FIXTURE.replace(
        "soft_threshold_max_zram = 55 %",
        "soft_threshold_max_zram = 9.99 %",
    );
    let zram_err = parse_config_str(&unrounded_cfg, MEM_TOTAL_16G_KIB)
        .expect_err("9.99 % zram threshold must fail")
        .to_string();
    assert!(
        zram_err.contains("'9.99 %' must be in [10; 90]%"),
        "{zram_err}"
    );

    // 3. -0.0 and -0 % inputs normalize to positive zero in config and display.
    let neg_zero_cfg = DESKTOP_CONFIG_FIXTURE
        .replace("psi_excess_duration = 30", "psi_excess_duration = -0.0")
        .replace(
            "hard_threshold_min_mem = 2 %",
            "hard_threshold_min_mem = -0.0 %",
        )
        .replace(
            "hard_threshold_min_swap = 4 %",
            "hard_threshold_min_swap = -0 %",
        );
    let parsed_zero = parse_config_str(&neg_zero_cfg, MEM_TOTAL_16G_KIB).expect("parse -0 values");
    assert!(parsed_zero.psi.excess_duration_secs.is_sign_positive());
    assert_eq!(
        parsed_zero.thresholds.hard_min_mem,
        ThresholdValue::Percent(0.0)
    );
    if let ThresholdValue::Percent(pct) = parsed_zero.thresholds.hard_min_mem {
        assert!(pct.is_sign_positive());
    }
    if let ThresholdValue::Percent(pct) = parsed_zero.thresholds.hard_min_swap {
        assert!(pct.is_sign_positive());
    }
    let rendered = format_config(&parsed_zero, MEM_TOTAL_16G_KIB, MEM_TOTAL_16G_KIB);
    assert!(!rendered.contains("-0"), "{rendered}");

    // 4. Duplicate mode flags and symmetric --help / --version combinations.
    assert_eq!(
        parse_args(vec![
            "-c".to_owned(),
            "a.conf".to_owned(),
            "--monitor".to_owned(),
            "--monitor".to_owned(),
        ]),
        Err(CliError::DuplicateFlag("--monitor".to_owned()))
    );
    assert_eq!(
        parse_args(vec!["--help".to_owned(), "--version".to_owned()]),
        Ok(CliAction::Help)
    );
    assert_eq!(
        parse_args(vec!["--version".to_owned(), "--help".to_owned()]),
        Ok(CliAction::Help)
    );
    assert_eq!(
        parse_args(vec![
            "--version".to_owned(),
            "--monitor".to_owned(),
            "-c".to_owned(),
            "a.conf".to_owned(),
        ]),
        Err(CliError::UnexpectedArguments("--version".to_owned()))
    );

    // 5. score_process_with_extra tolerates absent oom_score_adj and reuses preloaded euid.
    let root = TestRoot::new("kmsg_scorer");
    root.write("proc/446/oom_score", "120\n");
    root.write("proc/446/cmdline", "app\0--flag\0");
    let scoring_cfg = parse_config_str(DESKTOP_CONFIG_FIXTURE, MEM_TOTAL_16G_KIB).expect("config");
    let scored = score_process_with_extra(
        &root.sys_root(),
        446,
        Some(120),
        Some(0),
        &scoring_cfg.scoring,
        ExtraTableInfo::Cmdline,
        999,
    )
    .expect("missing oom_score_adj should still score process");
    assert_eq!(scored.oom_score_adj, 0);
    // 120 - 100 (@BADNESS_ADJ_RE_UID matches preloaded euid 0 without reading proc/446/status)
    assert_eq!(scored.scored.badness, 20);
    assert_eq!(scored.extra, "app --flag");

    // 6. Read-only kmsg watcher starts cleanly without write calibration and parses live records.
    let fifo_path = root.base.join("kmsg.fifo");
    let c_fifo = std::ffi::CString::new(fifo_path.to_str().expect("utf8 path")).expect("cstr");
    // SAFETY: valid C string path and standard FIFO permissions.
    assert_eq!(unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) }, 0);
    let mut fifo_writer = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&fifo_path)
        .expect("open fifo rw");
    let state = std::sync::Arc::new(KmsgState::new(Instant::now()));
    let logger = Logger::new();
    let handle = start_kmsg_watcher(&fifo_path, std::sync::Arc::clone(&state), false, logger)
        .expect("start read-only kmsg watcher");
    writeln!(
        fifo_writer,
        "3,1,100,-;Out of memory: Kill process 446 (app) score 120 or sacrifice child"
    )
    .expect("write kmsg event");
    let deadline = Instant::now() + Duration::from_secs(2);
    while state.elapsed_since_last_oom(Instant::now()).is_none() && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(10));
    }
    assert!(
        state.elapsed_since_last_oom(Instant::now()).is_some(),
        "expected kmsg watcher to record live OOM event without write calibration"
    );
    state.request_stop();
    handle.join().expect("join kmsg watcher");
}

#[test]
fn empty_executable_sub_mib_thresholds_and_help_precedence() {
    use std::ffi::{OsStr, OsString};
    use std::os::unix::ffi::OsStrExt;

    // 1. Empty executable token produces ExecError::EmptyExecutable across parsing/expansion/run paths.
    assert!(matches!(
        split_command_args("\"\" /bin/echo hi"),
        Err(ExecError::EmptyExecutable)
    ));
    assert!(matches!(
        expand_template_args("\"\" $PID", 42, "app", "foo.service"),
        Err(ExecError::EmptyExecutable)
    ));
    assert!(matches!(
        run_command_with_timeout(&[String::new(), "arg".to_owned()], Duration::from_secs(1)),
        Err(ExecError::EmptyExecutable)
    ));

    // 2. Sub-MiB swap threshold error shows exact KiB values rather than identical rounded MiB.
    let sub_mib_swap = DESKTOP_CONFIG_FIXTURE
        .replace(
            "soft_threshold_min_swap = 10 %",
            "soft_threshold_min_swap = 305 M",
        )
        .replace(
            "hard_threshold_min_swap = 4 %",
            "hard_threshold_min_swap = 4.0001 %",
        );
    let swap_cfg = parse_config_str(&sub_mib_swap, MEM_TOTAL_16G_KIB).expect("parse swap cfg");
    let swap_err = swap_cfg
        .validate_swap_thresholds(7_819_260)
        .expect_err("312778 KiB > 312320 KiB must fail")
        .to_string();
    assert!(swap_err.contains("KiB"), "{swap_err}");
    assert!(
        !swap_err.contains("305 MiB must be <= soft_threshold_min_swap (305 MiB"),
        "{swap_err}"
    );

    // 3. Sub-MiB validation warnings show distinct KiB values instead of identical rounded MiB.
    let sub_mib_warn = DESKTOP_CONFIG_FIXTURE
        .replace(
            "warning_threshold_min_mem = 20 %",
            "warning_threshold_min_mem = 49 %",
        )
        .replace(
            "soft_threshold_min_mem = 5 %",
            "soft_threshold_min_mem = 50 %",
        )
        .replace(
            "hard_threshold_min_mem = 2 %",
            "hard_threshold_min_mem = 1 %",
        );
    let warn_cfg = parse_config_str(&sub_mib_warn, 10_240).expect("parse warn cfg");
    let warnings = warn_cfg.validation_warnings(10_240, 10_240);
    assert!(
        warnings.iter().any(|w| w.contains(
            "warning_threshold_min_mem (5018 KiB) is below soft_threshold_min_mem (5120 KiB)"
        )),
        "{warnings:?}"
    );

    // 4. --help wins anywhere in argv; non-UTF-8 inline --config= cannot bypass MissingConfigPath.
    assert_eq!(
        parse_args(vec![
            "--help".to_owned(),
            "--check".to_owned(),
            "--tasks".to_owned(),
        ]),
        Ok(CliAction::Help)
    );
    assert_eq!(
        parse_args(vec![
            "--check".to_owned(),
            "--tasks".to_owned(),
            "--help".to_owned(),
        ]),
        Ok(CliAction::Help)
    );
    let non_utf8_inline = OsStr::from_bytes(b"--config=/tmp/\xff.conf").to_os_string();
    assert_eq!(
        parse_args(vec![
            OsString::from("-c"),
            non_utf8_inline,
            OsString::from("--check"),
        ]),
        Err(CliError::MissingConfigPath("-c".to_owned()))
    );
}

#[test]
fn command_template_inspection_and_swap_threshold_display() {
    let warn_insp = inspect_command_template("/bin/echo $PID", false).expect("inspect warning");
    assert_eq!(warn_insp.literal_program.as_deref(), Some("/bin/echo"));
    assert_eq!(warn_insp.unexpanded_vars, vec!["$PID"]);

    let multi_insp =
        inspect_command_template("/bin/echo ${HOME} \"$NAME\"", false).expect("inspect vars");
    assert_eq!(multi_insp.unexpanded_vars, vec!["${HOME}", "$NAME"]);

    let single_quoted = inspect_command_template("'$PID'", true).expect("inspect single-quoted");
    assert_eq!(single_quoted.literal_program.as_deref(), Some("$PID"));
    assert!(single_quoted.unexpanded_vars.is_empty());

    let dynamic_prog = inspect_command_template("$PID", true).expect("inspect dynamic");
    assert_eq!(dynamic_prog.literal_program, None);
    assert!(dynamic_prog.unexpanded_vars.is_empty());

    let mixed_insp = inspect_command_template("/bin/echo $PID $OTHER '$IGNORED' \\$ESCAPED", true)
        .expect("inspect mixed");
    assert_eq!(mixed_insp.literal_program.as_deref(), Some("/bin/echo"));
    assert_eq!(mixed_insp.unexpanded_vars, vec!["$OTHER"]);

    let custom_cfg = DESKTOP_CONFIG_FIXTURE
        .replace(
            "soft_threshold_min_swap = 10 %",
            "soft_threshold_min_swap = 9.99 %",
        )
        .replace(
            "hard_threshold_min_swap = 4 %",
            "hard_threshold_min_swap = 0.2 M",
        );
    let parsed = parse_config_str(&custom_cfg, MEM_TOTAL_16G_KIB).expect("parse custom cfg");

    let with_swap = format_config(&parsed, MEM_TOTAL_16G_KIB, 1_048_576);
    assert!(
        with_swap.contains("soft_threshold_min_swap:  102 MiB, 9.99 %"),
        "{with_swap}"
    );
    assert!(
        with_swap.contains("hard_threshold_min_swap:  205 KiB, 0.0 %"),
        "{with_swap}"
    );
    assert!(
        with_swap.contains("warning_threshold_min_swap:     500 MiB, 48.8 %"),
        "{with_swap}"
    );

    let no_swap = format_config(&parsed, MEM_TOTAL_16G_KIB, 0);
    assert!(
        no_swap.contains("warning_threshold_min_swap:     500 MiB"),
        "{no_swap}"
    );
    assert!(
        no_swap.contains("soft_threshold_min_swap:  9.99 %"),
        "{no_swap}"
    );
    assert!(
        no_swap.contains("hard_threshold_min_swap:  205 KiB"),
        "{no_swap}"
    );
}

#[test]
fn psi_soft_escalation_survives_cache_expiry_and_triggers_sigkill() {
    let config = parse_config_str(DESKTOP_CONFIG_FIXTURE, MEM_TOTAL_16G_KIB).expect("config");
    let expiry = cache_expiry_secs(&config);
    assert!(
        expiry > config.action.post_soft_action_delay_secs + config.psi.excess_duration_secs,
        "PSI cache expiry ({expiry}s) must exceed post_soft_action_delay + psi_excess_duration"
    );

    let t0 = Instant::now();
    let mut monitor = MonitorState::new(t0);
    let mut cache = VictimCache::new();
    let logger = Logger::new();
    let victim = ProcessId {
        pid: 777,
        starttime_ticks: 1234,
    };

    // PSI-only pressure: MemAvailable <= 5%, SwapFree = 50% (> 10%), PSI full_avg10 = 50 (>= 40).
    let low_mem_psi_only = MemorySnapshot {
        mem_total_kib: MEM_TOTAL_16G_KIB,
        mem_available_kib: 600_000,
        swap_total_kib: 2_000_000,
        swap_free_kib: 1_000_000,
        ..Default::default()
    };
    let high_psi = PsiSnapshot {
        full_avg10: 50.0,
        ..Default::default()
    };
    assert!(should_sample_psi(&config, &low_mem_psi_only));
    assert!(!should_sample_psi(
        &config,
        &MemorySnapshot {
            mem_total_kib: MEM_TOTAL_16G_KIB,
            mem_available_kib: 600_000,
            swap_total_kib: 0,
            ..Default::default()
        }
    ));
    assert!(!should_sample_psi(
        &config,
        &MemorySnapshot {
            mem_total_kib: MEM_TOTAL_16G_KIB,
            mem_available_kib: 10_000_000,
            swap_total_kib: 2_000_000,
            swap_free_kib: 1_000_000,
            ..Default::default()
        }
    ));

    // Initial soft action recorded at t0.
    cache.record_soft(victim, "stubborn".to_owned(), t0);
    monitor.record_action(t0);

    // Advance in 3s steps across post_soft_action_delay + psi_excess_duration (33s).
    let mut retriggered_at = None;
    for sec in (3..=36).step_by(3) {
        let now = t0 + Duration::from_secs(sec);
        let eval = monitor.evaluate(now, &config, low_mem_psi_only, 0, Some(high_psi), true);
        if eval.level < TriggerLevel::Soft {
            cache.expire_stale(now, expiry, &logger);
        } else {
            retriggered_at = Some((now, eval.level));
            break;
        }
    }

    let (retrigger_now, level) = retriggered_at.expect("PSI should retrigger soft level");
    assert_eq!(level, TriggerLevel::Soft);
    assert!(
        cache.get(&victim).is_some(),
        "victim must remain cached until PSI retriggers"
    );
    assert_eq!(
        decide_action_signal(
            level,
            victim,
            &cache,
            config.action.max_soft_exit_time_secs,
            retrigger_now,
        ),
        Some(ActionDecision::SendSignal(Signal::Kill))
    );
}

#[test]
fn format_duration_ancestry_cycles_comm_spaces_and_zombie_skip() {
    // 1. format_duration normalizes -0.0 / non-finite and avoids "60.0s" / "60min 0s".
    assert_eq!(format_duration(-0.0), "0.0s");
    assert_eq!(format_duration(-5.0), "0.0s");
    assert_eq!(format_duration(f64::NAN), "0.0s");
    assert_eq!(format_duration(f64::INFINITY), "0.0s");
    assert_eq!(format_duration(59.94), "59.9s");
    assert_eq!(format_duration(59.95), "1min 0s");
    assert_eq!(format_duration(59.99), "1min 0s");
    assert_eq!(format_duration(3599.6), "1h 0min 0s");

    // 2. read_ancestry stops cleanly on multi-node parent cycles.
    let root = TestRoot::new("ancestry_zombie");
    root.write(
        "proc/100/status",
        "Name:\tchild\nState:\tS\nPPid:\t50\nUid:\t1000\t1000\t1000\t1000\nGid:\t1000\t1000\t1000\t1000\n",
    );
    root.write("proc/50/comm", "node50 \n");
    root.write(
        "proc/50/status",
        "Name:\t node50 \nState:\tS\nPPid:\t20\nUid:\t1000\t1000\t1000\t1000\nGid:\t1000\t1000\t1000\t1000\n",
    );
    root.write("proc/20/comm", "node20\n");
    root.write(
        "proc/20/status",
        "Name:\tnode20\nState:\tS\nPPid:\t50\nUid:\t1000\t1000\t1000\t1000\nGid:\t1000\t1000\t1000\t1000\n",
    );

    let sys_root = root.sys_root();
    let ancestry = read_ancestry(&sys_root, 100, 16);
    assert_eq!(
        ancestry,
        vec![(50, "node50 ".to_owned()), (20, "node20".to_owned())]
    );
    assert_eq!(
        read_comm(&sys_root, 50).expect("comm").as_deref(),
        Some("node50 ")
    );
    let parsed_status = parse_status_text(
        "Name:\t node50 \nState:\tS\nPPid:\t20\nUid:\t1000\t1000\t1000\t1000\nGid:\t1000\t1000\t1000\t1000\n",
    )
    .expect("status");
    assert_eq!(parsed_status.name, " node50 ");

    // 3. select_victim skips a top-badness zombie and picks the next live process.
    let zombie_root = TestRoot::new("zombie_skip");
    zombie_root.write(
        "proc/meminfo",
        "MemTotal:       16777216 kB\n\
         MemFree:          100000 kB\n\
         MemAvailable:     600000 kB\n\
         Buffers:               0 kB\n\
         Cached:                0 kB\n\
         SReclaimable:          0 kB\n\
         Shmem:                 0 kB\n\
         SwapTotal:       2000000 kB\n\
         SwapFree:         150000 kB\n",
    );
    zombie_root.write("proc/uptime", "1000.00 0.00\n");
    zombie_root.write("proc/1/comm", "systemd\n");
    zombie_root.write("proc/1/oom_score", "0\n");
    // Top oom_score candidate (PID 600) is already a zombie.
    zombie_root.write("proc/600/oom_score", "900\n");
    zombie_root.write("proc/600/oom_score_adj", "0\n");
    zombie_root.write("proc/600/comm", "dead-hog\n");
    zombie_root.write(
        "proc/600/stat",
        "600 (dead-hog) Z 1 600 600 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 12000 0 0\n",
    );
    // Second candidate (PID 601) is alive.
    zombie_root.write("proc/601/oom_score", "700\n");
    zombie_root.write("proc/601/oom_score_adj", "0\n");
    zombie_root.write("proc/601/comm", "live-hog\n");
    zombie_root.write(
        "proc/601/stat",
        "601 (live-hog) S 1 601 601 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 12345 0 0\n",
    );
    zombie_root.write(
        "proc/601/status",
        "Name:\tlive-hog\nState:\tS\nPPid:\t1\nUid:\t1000\t1000\t1000\t1000\nGid:\t1000\t1000\t1000\t1000\nVmSize:\t102400 kB\nVmRSS:\t51200 kB\nVmSwap:\t0 kB\n",
    );
    zombie_root.write("proc/601/cgroup", "0::/user.slice\n");

    let zsys = zombie_root.sys_root();
    let cfg = parse_config_str(DESKTOP_CONFIG_FIXTURE, MEM_TOTAL_16G_KIB).expect("config");
    let mut mem_reader = MemInfoReader::new(&zsys).expect("meminfo");
    let mem_snap = mem_reader.read().expect("read meminfo");
    let mut psi_reader = PsiReader::new(zombie_root.base.join("proc/pressure/memory"));
    let mut monitor = MonitorState::new(Instant::now());
    let eval = monitor.evaluate(Instant::now(), &cfg, mem_snap, 0, None, false);
    assert_eq!(eval.level, TriggerLevel::Soft);

    let mut cache = VictimCache::new();
    let mut stats = ActionStats::new();
    let runner = CommandRunner::new();
    let mut notifier = Notifier::new();
    let logger = Logger::new();
    apply_corrective_action(
        &zsys,
        &cfg,
        &mut mem_reader,
        &mut psi_reader,
        false,
        &mut monitor,
        &mut cache,
        &mut stats,
        &logger,
        &eval,
        999,
        true,
        None,
        &runner,
        &mut notifier,
        Instant::now(),
    );

    assert!(
        cache
            .get(&ProcessId {
                pid: 600,
                starttime_ticks: 12000,
            })
            .is_none(),
        "zombie top candidate must be skipped"
    );
    assert!(
        cache
            .get(&ProcessId {
                pid: 601,
                starttime_ticks: 12345,
            })
            .is_some(),
        "next live candidate must be selected"
    );
}

#[test]
fn signal_verification_exec_spawn_and_big_endian_dbus() {
    // 1. send_signal_verified rejects pid <= 1 and mismatched starttime.
    let root = TestRoot::new("sig_verify");
    let sys_root = root.sys_root();
    assert!(matches!(
        send_signal_verified(&sys_root, 0, 1, Signal::Term),
        Err(SignalError::ProcessGone)
    ));
    assert!(matches!(
        send_signal_verified(&sys_root, 1, 1, Signal::Term),
        Err(SignalError::ProcessGone)
    ));
    let self_pid = std::process::id();
    root.write(
        &format!("proc/{self_pid}/stat"),
        &format!(
            "{self_pid} (test) S 1 {self_pid} {self_pid} 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 4242 0 0\n"
        ),
    );
    assert!(matches!(
        send_signal_verified(&sys_root, self_pid, 9999, Signal::Term),
        Err(SignalError::ProcessGone)
    ));

    // 2. CommandRunner::spawn_command rejects empty argv and empty argv[0] synchronously.
    let runner = CommandRunner::new();
    let logger = Logger::new();
    assert!(matches!(
        runner.spawn_command(Vec::new(), Duration::from_secs(1), logger),
        Err(ExecError::EmptyCommand)
    ));
    assert!(matches!(
        runner.spawn_command(
            vec![String::new(), "arg".to_owned()],
            Duration::from_secs(1),
            logger
        ),
        Err(ExecError::EmptyExecutable)
    ));

    // 3. Big-endian ('B') D-Bus message decoding with diverse header variant types.
    let mut fields: Vec<u8> = Vec::new();
    // Reply serial (code 5, sig 'u', value 42 BE)
    fields.extend_from_slice(&[5, 1, b'u', 0]);
    fields.extend_from_slice(&42u32.to_be_bytes());
    // Byte field (code 99, sig 'y', value 7)
    mock_pad_8(&mut fields);
    fields.extend_from_slice(&[99, 1, b'y', 0, 7]);
    // Int16 field (code 98, sig 'n', value -3 BE)
    mock_pad_8(&mut fields);
    fields.extend_from_slice(&[98, 1, b'n', 0]);
    fields.extend_from_slice(&(-3i16).to_be_bytes());
    // Int32 field (code 97, sig 'i', value -9 BE)
    mock_pad_8(&mut fields);
    fields.extend_from_slice(&[97, 1, b'i', 0]);
    fields.extend_from_slice(&(-9i32).to_be_bytes());
    // Uint64 field (code 96, sig 't', aligned to 8 after sig)
    mock_pad_8(&mut fields);
    fields.extend_from_slice(&[96, 1, b't', 0, 0, 0, 0, 0]);
    fields.extend_from_slice(&0x0102_0304_0506_0708u64.to_be_bytes());
    // Signature field (code 8, sig 'g', value "u")
    mock_pad_8(&mut fields);
    fields.extend_from_slice(&[8, 1, b'g', 0, 1, b'u', 0]);

    let fields_len = fields.len() as u32;
    mock_pad_8(&mut fields);
    let body = 99u32.to_be_bytes();

    let mut frame = Vec::new();
    frame.extend_from_slice(&[b'B', 2, 0, 1]);
    frame.extend_from_slice(&(body.len() as u32).to_be_bytes());
    frame.extend_from_slice(&7u32.to_be_bytes());
    frame.extend_from_slice(&fields_len.to_be_bytes());
    frame.extend_from_slice(&fields);
    frame.extend_from_slice(&body);

    let mut cursor = std::io::Cursor::new(frame);
    let decoded = read_message(&mut cursor).expect("decode big-endian D-Bus frame");
    assert!(!decoded.endian_is_le);
    assert_eq!(decoded.msg_type, 2);
    assert_eq!(decoded.reply_serial, Some(42));
    assert_eq!(decoded.body, 99u32.to_be_bytes());
}

#[test]
fn cli_parses_generate_config_variants_and_rejects_invalid_combinations() {
    use std::ffi::{OsStr, OsString};
    use std::os::unix::ffi::OsStrExt;

    assert_eq!(GenerateProfile::Auto.as_str(), "auto");
    assert_eq!(GenerateProfile::Default.as_str(), "default");
    assert_eq!(GenerateProfile::Desktop.as_str(), "desktop");

    assert_eq!(
        parse_args(vec!["--generate-config"]),
        Ok(CliAction::GenerateConfig {
            profile: GenerateProfile::Auto,
            output_path: None,
        })
    );
    assert_eq!(
        parse_args(vec!["--generate-config", "auto"]),
        Ok(CliAction::GenerateConfig {
            profile: GenerateProfile::Auto,
            output_path: None,
        })
    );
    assert_eq!(
        parse_args(vec!["--generate-config=auto"]),
        Ok(CliAction::GenerateConfig {
            profile: GenerateProfile::Auto,
            output_path: None,
        })
    );
    assert_eq!(
        parse_args(vec!["--generate-config", "desktop"]),
        Ok(CliAction::GenerateConfig {
            profile: GenerateProfile::Desktop,
            output_path: None,
        })
    );
    assert_eq!(
        parse_args(vec!["--generate-config=default", "-c", "/tmp/out.conf"]),
        Ok(CliAction::GenerateConfig {
            profile: GenerateProfile::Default,
            output_path: Some(PathBuf::from("/tmp/out.conf")),
        })
    );
    assert_eq!(
        parse_args(vec!["-c", "/tmp/out.conf", "--generate-config"]),
        Ok(CliAction::GenerateConfig {
            profile: GenerateProfile::Auto,
            output_path: Some(PathBuf::from("/tmp/out.conf")),
        })
    );
    assert_eq!(
        parse_args(vec!["--generate-config", "-c=/tmp/out.conf"]),
        Ok(CliAction::GenerateConfig {
            profile: GenerateProfile::Auto,
            output_path: Some(PathBuf::from("/tmp/out.conf")),
        })
    );
    let non_utf8_path = OsStr::from_bytes(b"/tmp/oxihang-\xff.conf").to_os_string();
    assert_eq!(
        parse_args(vec![
            OsString::from("--generate-config"),
            OsString::from("-c"),
            non_utf8_path.clone(),
        ]),
        Ok(CliAction::GenerateConfig {
            profile: GenerateProfile::Auto,
            output_path: Some(PathBuf::from(non_utf8_path)),
        })
    );
    assert_eq!(
        parse_args(vec!["--generate-config", "--help"]),
        Ok(CliAction::Help)
    );
    assert_eq!(
        parse_args(vec!["--generate-config", "-v"]),
        Err(CliError::UnexpectedArguments("-v".to_owned()))
    );
    assert_eq!(
        parse_args(vec!["--generate-config=bogus"]),
        Err(CliError::InvalidGenerateProfile("bogus".to_owned()))
    );
    assert_eq!(
        parse_args(vec!["--generate-config", "bogus"]),
        Err(CliError::InvalidGenerateProfile("bogus".to_owned()))
    );
    assert_eq!(
        parse_args(vec!["--generate-config", ""]),
        Err(CliError::InvalidGenerateProfile(String::new()))
    );
    assert_eq!(
        parse_args(vec!["--generate-config="]),
        Err(CliError::InvalidGenerateProfile(String::new()))
    );
    let non_utf8_inline = OsStr::from_bytes(b"--generate-config=\xff").to_os_string();
    assert!(matches!(
        parse_args(vec![non_utf8_inline]),
        Err(CliError::InvalidGenerateProfile(_))
    ));
    let non_utf8_arg = OsStr::from_bytes(b"\xff").to_os_string();
    assert!(matches!(
        parse_args(vec![OsString::from("--generate-config"), non_utf8_arg]),
        Err(CliError::InvalidGenerateProfile(_))
    ));
    assert_eq!(
        parse_args(vec!["--generate-config", "--generate-config"]),
        Err(CliError::DuplicateFlag("--generate-config".to_owned()))
    );
    assert_eq!(
        parse_args(vec!["--generate-config", "--generate-config=desktop"]),
        Err(CliError::DuplicateFlag("--generate-config".to_owned()))
    );
    assert_eq!(
        parse_args(vec!["--generate-config", "--generate-config", "bogus"]),
        Err(CliError::DuplicateFlag("--generate-config".to_owned()))
    );
    assert_eq!(
        parse_args(vec!["--check", "-c", "a.conf", "--generate-config=bogus"]),
        Err(CliError::ConflictingModes)
    );
    assert_eq!(
        parse_args(vec!["--generate-config", "--dry-run"]),
        Err(CliError::DryRunWithoutMonitor)
    );
    assert_eq!(
        parse_args(vec!["--generate-config", "--check", "-c", "a.conf"]),
        Err(CliError::ConflictingModes)
    );
    assert_eq!(
        parse_args(vec!["--generate-config", "-c"]),
        Err(CliError::MissingConfigPath("-c".to_owned()))
    );
    assert_eq!(
        parse_args(vec!["-c", "--generate-config"]),
        Err(CliError::MissingConfigPath("-c".to_owned()))
    );
    assert_eq!(
        parse_args(vec!["-c", "--generate-config=desktop"]),
        Err(CliError::MissingConfigPath("-c".to_owned()))
    );
}

#[test]
fn generate_config_detects_desktop_zram_psi_and_headless_swapless() {
    // 1. Desktop host with zram-only swap, PSI, Wayland compositor, and PipeWire audio.
    let desktop_root = TestRoot::new("gen_desktop");
    desktop_root.write(
        "proc/meminfo",
        "MemTotal:        8000000 kB\n\
         MemFree:         1000000 kB\n\
         MemAvailable:    4000000 kB\n\
         SwapTotal:       8000000 kB\n\
         SwapFree:        7000000 kB\n",
    );
    desktop_root.write(
        "proc/swaps",
        "Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n\
         /dev/zram0                              partition\t8000000\t\t1000000\t\t100\n",
    );
    desktop_root.write("sys/block/zram0/disksize", "8192000000\n");
    desktop_root.write(
        "proc/pressure/memory",
        "some avg10=0.00 avg60=0.00 avg300=0.00 total=0\n\
         full avg10=0.00 avg60=0.00 avg300=0.00 total=0\n",
    );
    desktop_root.write("proc/100/comm", "gnome-shell\n");
    desktop_root.write("proc/101/comm", "noctalia\n");
    desktop_root.write("proc/102/comm", "pipewire\n");
    desktop_root.write("proc/103/comm", "pipewire-pulse\n");
    desktop_root.write("proc/104/comm", "wireplumber\n");

    let generated = generate_config(&desktop_root.sys_root(), GenerateProfile::Auto)
        .expect("generate desktop config");
    assert_eq!(generated.profile, ResolvedProfile::Desktop);
    assert!(generated.probe.has_zram);
    assert!(generated.probe.zram_only_swap);
    assert!(generated.probe.psi_available);
    assert!(generated.content.contains("zram_checking_enabled = True"));
    assert!(generated.content.contains("psi_checking_enabled = True"));
    assert!(
        generated.content.contains(
            "@BADNESS_ADJ_RE_NAME -300 /// ^(gnome\\-shell|noctalia|pipewire|pipewire\\-pulse|wireplumber)$"
        ),
        "{}",
        generated.content
    );
    let parsed = parse_config_str(&generated.content, 8_000_000).expect("reparse generated");
    assert!(parsed.zram.checking_enabled);
    assert!(parsed.psi.checking_enabled);
    assert!(parsed.notify.post_action_gui_notifications);
    assert!(parsed.validation_warnings(8_000_000, 8_000_000).is_empty());

    // Explicit `default` profile on the same host omits desktop notifications & desktop rules.
    let explicit_default = generate_config(&desktop_root.sys_root(), GenerateProfile::Default)
        .expect("generate explicit default");
    assert_eq!(explicit_default.profile, ResolvedProfile::Default);
    assert!(
        !explicit_default
            .content
            .contains("@BADNESS_ADJ_RE_NAME -300")
    );
    let parsed_default = parse_config_str(&explicit_default.content, 8_000_000).expect("reparse");
    assert!(!parsed_default.notify.post_action_gui_notifications);
    assert!(parsed_default.zram.checking_enabled);

    // 2. Mixed zram + disk swap with ZFS ARC sets zram_only_swap = false and notes ZFS.
    let mixed_root = TestRoot::new("gen_mixed");
    mixed_root.write(
        "proc/meminfo",
        "MemTotal:        8000000 kB\n\
         MemFree:         1000000 kB\n\
         MemAvailable:    4000000 kB\n\
         SwapTotal:       8000000 kB\n\
         SwapFree:        7000000 kB\n",
    );
    mixed_root.write(
        "proc/swaps",
        "Filename\tType\tSize\tUsed\tPriority\n\
         /dev/zram0\tpartition\t4000000\t1000\t100\n\
         /dev/nvme0n1p2\tpartition\t4000000\t0\t10\n",
    );
    mixed_root.write(
        "proc/spl/kstat/zfs/arcstats",
        "12 1 0x01 100 0 0 0\nname type data\nc_min 4 1048576\nsize 4 2097152\n",
    );
    mixed_root.write("proc/10/comm", "pipewire\n");
    let mixed_gen =
        generate_config(&mixed_root.sys_root(), GenerateProfile::Auto).expect("mixed config");
    assert_eq!(mixed_gen.profile, ResolvedProfile::Default);
    assert!(mixed_gen.probe.has_zram);
    assert!(!mixed_gen.probe.zram_only_swap);
    assert!(mixed_gen.probe.has_zfs);
    assert!(mixed_gen.content.contains("(with zram)"));
    assert!(mixed_gen.content.contains("ZFS ARC detected"));
    assert!(mixed_gen.content.contains("zram_checking_enabled = True"));

    // 3. Swapless host with readable PSI and non-swap zram disables both cleanly (zero warnings).
    let server_root = TestRoot::new("gen_server");
    server_root.write(
        "proc/meminfo",
        "MemTotal:       16777216 kB\n\
         MemFree:         8000000 kB\n\
         MemAvailable:   12000000 kB\n\
         SwapTotal:             0 kB\n\
         SwapFree:              0 kB\n",
    );
    server_root.write("sys/block/zram0/disksize", "1048576\n");
    server_root.write(
        "proc/pressure/memory",
        "some avg10=0.00 avg60=0.00 avg300=0.00 total=0\n\
         full avg10=0.00 avg60=0.00 avg300=0.00 total=0\n",
    );
    server_root.write("proc/200/comm", "sshd\n");

    let srv_gen = generate_config(&server_root.sys_root(), GenerateProfile::Auto)
        .expect("generate server config");
    assert_eq!(srv_gen.profile, ResolvedProfile::Default);
    assert!(srv_gen.probe.has_zram);
    assert!(!srv_gen.probe.should_enable_zram());
    assert!(srv_gen.probe.psi_available);
    assert!(!srv_gen.probe.should_enable_psi());
    assert!(srv_gen.content.contains("zram_checking_enabled = False"));
    assert!(srv_gen.content.contains("psi_checking_enabled = False"));
    assert!(srv_gen.content.contains("disabled (requires swap)"));
    let parsed_srv = parse_config_str(&srv_gen.content, MEM_TOTAL_16G_KIB).expect("reparse server");
    assert!(!parsed_srv.zram.checking_enabled);
    assert!(!parsed_srv.psi.checking_enabled);
    assert!(
        parsed_srv
            .validation_warnings(MEM_TOTAL_16G_KIB, 0)
            .is_empty()
    );

    // Explicit desktop with no detected desktop processes omits the custom -300 rule cleanly.
    let explicit_desk = generate_config(&server_root.sys_root(), GenerateProfile::Desktop)
        .expect("explicit desktop");
    assert_eq!(explicit_desk.profile, ResolvedProfile::Desktop);
    assert!(!explicit_desk.content.contains("@BADNESS_ADJ_RE_NAME -300"));

    // Direct library call with has_gui_env + malformed names filters empty/control entries safely.
    let mut bad_names = std::collections::BTreeSet::new();
    bad_names.insert(String::new());
    bad_names.insert("bad\rname".to_owned());
    bad_names.insert("bad\nname".to_owned());
    bad_names.insert("niri".to_owned());
    let custom_probe = SystemProbe {
        mem_total_kib: MEM_TOTAL_16G_KIB,
        swap_total_kib: 0,
        has_zfs: false,
        has_zram: false,
        zram_only_swap: false,
        psi_available: false,
        has_gui_env: true,
        desktop_session_procs: bad_names,
        desktop_audio: std::collections::BTreeSet::new(),
    };
    let rendered_custom =
        render_generated_config(GenerateProfile::Auto, &custom_probe).expect("render custom probe");
    assert_eq!(rendered_custom.profile, ResolvedProfile::Desktop);
    assert!(
        rendered_custom
            .content
            .contains("@BADNESS_ADJ_RE_NAME -300 /// ^(niri)$")
    );
    assert!(!rendered_custom.content.contains('\r'));

    // Missing /proc/meminfo fails with GenerateError::MemInfo.
    let empty_root = TestRoot::new("gen_missing_meminfo");
    assert!(matches!(
        generate_config(&empty_root.sys_root(), GenerateProfile::Auto),
        Err(GenerateError::MemInfo(_))
    ));

    // Malformed X11 DISPLAY strings are rejected in session discovery.
    let bad_disp_root = TestRoot::new("bad_x11_display");
    for (idx, disp) in [":+0", ":0.", ":0.invalid", ":0.0.0", ":10"]
        .iter()
        .enumerate()
    {
        let pid = 700 + idx;
        bad_disp_root.write(
            &format!("proc/{pid}/environ"),
            &format!(
                "HOME=/home/user\0DISPLAY={disp}\0DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus\0"
            ),
        );
        bad_disp_root.write(
            &format!("proc/{pid}/status"),
            "Name:\tapp\nState:\tS\nPPid:\t1\nUid:\t1000\t1000\t1000\t1000\nGid:\t1000\t1000\t1000\t1000\n",
        );
    }
    assert!(discover_sessions(&bad_disp_root.sys_root(), 0).is_empty());

    // 4. CLI binary: stdout mode, new file write, overwrite refusal, and dangling symlink refusal.
    let bin = env!("CARGO_BIN_EXE_oxihang");
    let stdout_run = std::process::Command::new(bin)
        .args(["--generate-config", "default"])
        .output()
        .expect("run oxihang stdout");
    assert!(stdout_run.status.success());
    let stdout_text = String::from_utf8(stdout_run.stdout).expect("utf8 stdout");
    assert!(stdout_text.starts_with("## Generated by oxihang --generate-config"));
    parse_config_str(&stdout_text, MEM_TOTAL_16G_KIB).expect("stdout must be pure valid config");

    let out_file = server_root.base.join("generated.conf");
    let first = std::process::Command::new(bin)
        .args(["--generate-config", "default", "-c"])
        .arg(&out_file)
        .output()
        .expect("run oxihang --generate-config");
    assert!(
        first.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&first.stderr)
    );
    let written = fs::read_to_string(&out_file).expect("read generated file");
    assert!(written.contains("Generated by oxihang --generate-config"));

    let second = std::process::Command::new(bin)
        .args(["--generate-config", "default", "-c"])
        .arg(&out_file)
        .output()
        .expect("run oxihang overwrite check");
    assert!(!second.status.success());
    let stderr = String::from_utf8_lossy(&second.stderr);
    assert!(
        stderr.contains("Refusing to overwrite existing path"),
        "unexpected stderr: {stderr}"
    );

    let symlink_target = server_root.base.join("should_not_exist.conf");
    let dangling_link = server_root.base.join("dangling.conf");
    std::os::unix::fs::symlink(&symlink_target, &dangling_link).expect("create dangling symlink");
    let third = std::process::Command::new(bin)
        .args(["--generate-config", "default", "-c"])
        .arg(&dangling_link)
        .output()
        .expect("run oxihang dangling symlink check");
    assert!(!third.status.success());
    assert!(
        !symlink_target.exists(),
        "dangling symlink target must not be created"
    );
}
