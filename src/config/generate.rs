use std::collections::BTreeSet;
use std::fs;

use thiserror::Error;

use crate::action::notify::is_valid_x11_display;
use crate::cli::GenerateProfile;
use crate::config::parser::{ConfigError, parse_config_str};
use crate::sys::meminfo::{MemInfoError, MemInfoReader, kib_to_mib};
use crate::sys::proc::{list_pids, read_comm};
use crate::sys::psi::PsiReader;
use crate::sys::root::SysRoot;

const DEFAULT_TEMPLATE: &str = include_str!("../../config/oxihang.conf");
const DESKTOP_TEMPLATE: &str = include_str!("../../config/oxihang-desktop.conf");
const DESKTOP_RULES_ANCHOR: &str = "@BADNESS_ADJ_RE_UID -100 /// ^0$";

const DESKTOP_SESSION_COMMS: &[&str] = &[
    "Hyprland",
    "Xorg",
    "Xwayland",
    "bspwm",
    "cinnamon",
    "cosmic-comp",
    "dunst",
    "gnome-shell",
    "i3",
    "kwin_wayland",
    "kwin_x11",
    "labwc",
    "mako",
    "marco",
    "mutter",
    "niri",
    "noctalia",
    "openbox",
    "plasmashell",
    "river",
    "sway",
    "swaync",
    "waybar",
    "wayfire",
    "weston",
    "xfwm4",
];

const DESKTOP_AUDIO_COMMS: &[&str] = &["pipewire", "pipewire-pulse", "pulseaudio", "wireplumber"];

/// Resolved configuration profile emitted by `--generate-config`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResolvedProfile {
    Default,
    Desktop,
}

impl ResolvedProfile {
    /// Canonical profile label.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Default => "default",
            Self::Desktop => "desktop",
        }
    }
}

/// Host capabilities and active desktop components detected under a `SysRoot`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SystemProbe {
    pub mem_total_kib: u64,
    pub swap_total_kib: u64,
    pub has_zfs: bool,
    pub has_zram: bool,
    pub zram_only_swap: bool,
    pub psi_available: bool,
    pub has_gui_env: bool,
    pub desktop_session_procs: BTreeSet<String>,
    pub desktop_audio: BTreeSet<String>,
}

impl SystemProbe {
    /// Whether this host should enable zram checks (requires swap and active zram).
    pub fn should_enable_zram(&self) -> bool {
        self.has_zram && self.swap_total_kib > 0
    }

    /// Whether this host should enable PSI checks (requires readable PSI and swap).
    pub fn should_enable_psi(&self) -> bool {
        self.psi_available && self.swap_total_kib > 0
    }

    /// Whether auto-profile detection should select the desktop profile.
    pub fn looks_like_desktop(&self) -> bool {
        !self.desktop_session_procs.is_empty() || self.has_gui_env
    }
}

/// Output produced by [`generate_config`] and [`render_generated_config`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GeneratedConfig {
    pub profile: ResolvedProfile,
    pub probe: SystemProbe,
    pub content: String,
}

/// Errors returned while probing the host or rendering a generated config.
#[derive(Debug, Error)]
pub enum GenerateError {
    #[error("failed reading /proc/meminfo: {0}")]
    MemInfo(#[from] MemInfoError),
    #[error("built-in config template is missing key '{0}'")]
    TemplateMissingKey(&'static str),
    #[error("built-in config template is missing anchor '{0}'")]
    TemplateAnchorMissing(&'static str),
    #[error("generated config failed self-validation: {0}")]
    Validation(#[from] ConfigError),
}

/// Probe host memory, swap, zram, PSI, and active desktop components under `root`.
pub fn probe_system(root: &SysRoot) -> Result<SystemProbe, GenerateError> {
    let mut mem_reader = MemInfoReader::new(root)?;
    let mem = mem_reader.read()?;
    let (has_zram, zram_only_swap) = probe_zram(root);
    let psi_available = PsiReader::new(root.proc_path("pressure/memory"))
        .read()
        .is_ok();
    let (desktop_session_procs, desktop_audio) = probe_desktop_processes(root);
    let has_gui_env = root.is_system() && has_current_gui_env();

    Ok(SystemProbe {
        mem_total_kib: mem.mem_total_kib,
        swap_total_kib: mem.swap_total_kib,
        has_zfs: mem_reader.has_zfs(),
        has_zram,
        zram_only_swap,
        psi_available,
        has_gui_env,
        desktop_session_procs,
        desktop_audio,
    })
}

/// Probe `root` and generate a validated configuration tailored to the host.
pub fn generate_config(
    root: &SysRoot,
    requested: GenerateProfile,
) -> Result<GeneratedConfig, GenerateError> {
    let probe = probe_system(root)?;
    render_generated_config(requested, &probe)
}

/// Render and self-validate a configuration from an explicit [`SystemProbe`].
pub fn render_generated_config(
    requested: GenerateProfile,
    probe: &SystemProbe,
) -> Result<GeneratedConfig, GenerateError> {
    let profile = match requested {
        GenerateProfile::Auto => {
            if probe.looks_like_desktop() {
                ResolvedProfile::Desktop
            } else {
                ResolvedProfile::Default
            }
        }
        GenerateProfile::Default => ResolvedProfile::Default,
        GenerateProfile::Desktop => ResolvedProfile::Desktop,
    };

    let base_template = match profile {
        ResolvedProfile::Default => DEFAULT_TEMPLATE,
        ResolvedProfile::Desktop => DESKTOP_TEMPLATE,
    };

    let zram_val = if probe.should_enable_zram() {
        "True"
    } else {
        "False"
    };
    let psi_val = if probe.should_enable_psi() {
        "True"
    } else {
        "False"
    };

    let mut body = replace_config_key(base_template, "zram_checking_enabled", zram_val)?;
    body = replace_config_key(&body, "psi_checking_enabled", psi_val)?;

    if profile == ResolvedProfile::Desktop {
        let mut protected: BTreeSet<&str> = BTreeSet::new();
        for name in probe
            .desktop_session_procs
            .iter()
            .chain(probe.desktop_audio.iter())
        {
            if !name.is_empty() && !name.chars().any(char::is_control) {
                protected.insert(name.as_str());
            }
        }
        if !protected.is_empty() {
            let escaped: Vec<String> = protected.iter().map(|name| regex::escape(name)).collect();
            let rule_block = format!(
                "\n## Protect detected desktop session and audio components\n@BADNESS_ADJ_RE_NAME -300 /// ^({})$",
                escaped.join("|")
            );
            body = insert_after_line(&body, DESKTOP_RULES_ANCHOR, &rule_block)?;
        }
    }

    let header = format_header(requested, profile, probe);
    let mut content = String::with_capacity(header.len() + body.len() + 1);
    content.push_str(&header);
    content.push_str(&body);
    if !content.ends_with('\n') {
        content.push('\n');
    }

    // Guarantee generated output always passes the daemon's own parser and swap validation.
    let parsed = parse_config_str(&content, probe.mem_total_kib)?;
    parsed.validate_swap_thresholds(probe.swap_total_kib)?;

    Ok(GeneratedConfig {
        profile,
        probe: probe.clone(),
        content,
    })
}

fn format_header(
    requested: GenerateProfile,
    resolved: ResolvedProfile,
    probe: &SystemProbe,
) -> String {
    let profile_note = if requested == GenerateProfile::Auto {
        format!("{} (auto-detected)", resolved.as_str())
    } else {
        resolved.as_str().to_owned()
    };

    let swap_note = if probe.swap_total_kib == 0 {
        if probe.has_zram {
            "none (zram active)".to_owned()
        } else {
            "none".to_owned()
        }
    } else if probe.zram_only_swap {
        format!("{} MiB (zram-only)", kib_to_mib(probe.swap_total_kib))
    } else if probe.has_zram {
        format!("{} MiB (with zram)", kib_to_mib(probe.swap_total_kib))
    } else {
        format!("{} MiB", kib_to_mib(probe.swap_total_kib))
    };

    let psi_note = if probe.should_enable_psi() {
        "enabled"
    } else if !probe.psi_available {
        "unavailable"
    } else {
        "disabled (requires swap)"
    };

    let zfs_suffix = if probe.has_zfs {
        ", ZFS ARC detected"
    } else {
        ""
    };

    format!(
        "## Generated by oxihang --generate-config (profile: {profile_note})\n\
         ## Detected: RAM {} MiB, Swap {swap_note}, PSI {psi_note}{zfs_suffix}\n\n",
        kib_to_mib(probe.mem_total_kib),
    )
}

fn probe_zram(root: &SysRoot) -> (bool, bool) {
    let mut zram_swaps: usize = 0;
    let mut non_zram_swaps: usize = 0;

    if let Ok(swaps_text) = fs::read_to_string(root.proc_path("swaps")) {
        for line in swaps_text.lines().skip(1) {
            let Some(device) = line.split_ascii_whitespace().next() else {
                continue;
            };
            if is_zram_device_path(device) {
                zram_swaps += 1;
            } else {
                non_zram_swaps += 1;
            }
        }
    }

    let has_active_zram_block = has_configured_zram_device(root);
    let has_zram = zram_swaps > 0 || has_active_zram_block;
    let zram_only_swap = zram_swaps > 0 && non_zram_swaps == 0;
    (has_zram, zram_only_swap)
}

fn is_zram_name(name: &str) -> bool {
    name.strip_prefix("zram")
        .is_some_and(|rest| !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit()))
}

fn is_zram_device_path(device: &str) -> bool {
    device.strip_prefix("/dev/").is_some_and(is_zram_name)
}

fn has_configured_zram_device(root: &SysRoot) -> bool {
    let Ok(entries) = fs::read_dir(root.sys_path("block")) else {
        return false;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        if !name.to_str().is_some_and(is_zram_name) {
            continue;
        }
        let path = entry.path();
        if let Ok(raw) = fs::read_to_string(path.join("disksize"))
            && raw.trim().parse::<u64>().is_ok_and(|bytes| bytes > 0)
        {
            return true;
        }
    }
    false
}

fn probe_desktop_processes(root: &SysRoot) -> (BTreeSet<String>, BTreeSet<String>) {
    let mut compositors = BTreeSet::new();
    let mut audio = BTreeSet::new();

    let Ok(pids) = list_pids(root) else {
        return (compositors, audio);
    };

    for pid in pids {
        let Ok(Some(comm)) = read_comm(root, pid) else {
            continue;
        };
        if DESKTOP_SESSION_COMMS.contains(&comm.as_str()) {
            compositors.insert(comm);
        } else if DESKTOP_AUDIO_COMMS.contains(&comm.as_str()) {
            audio.insert(comm);
        }
    }

    (compositors, audio)
}

fn has_current_gui_env() -> bool {
    let has_wayland = std::env::var_os("WAYLAND_DISPLAY").is_some_and(|v| !v.is_empty());
    let has_x11 = std::env::var("DISPLAY").is_ok_and(|d| is_valid_x11_display(&d));
    has_wayland || has_x11
}

fn replace_config_key(
    template: &str,
    key: &'static str,
    value: &str,
) -> Result<String, GenerateError> {
    let mut replaced = false;
    let mut out = String::with_capacity(template.len() + 16);

    for line in template.split_inclusive('\n') {
        let (body, newline) = match line.strip_suffix('\n') {
            Some(stripped) => (stripped, "\n"),
            None => (line, ""),
        };
        let is_target = !body.starts_with(['#', ' ', '\t', '@'])
            && body
                .split_once('=')
                .is_some_and(|(lhs, _)| lhs.trim() == key);

        if is_target {
            out.push_str(key);
            out.push_str(" = ");
            out.push_str(value);
            out.push_str(newline);
            replaced = true;
        } else {
            out.push_str(line);
        }
    }

    if replaced {
        Ok(out)
    } else {
        Err(GenerateError::TemplateMissingKey(key))
    }
}

fn insert_after_line(
    content: &str,
    anchor: &'static str,
    insertion: &str,
) -> Result<String, GenerateError> {
    let mut inserted = false;
    let mut out = String::with_capacity(content.len() + insertion.len() + 2);

    for line in content.split_inclusive('\n') {
        let trimmed = line.strip_suffix('\n').unwrap_or(line);
        out.push_str(line);
        if !inserted && trimmed == anchor {
            if !line.ends_with('\n') {
                out.push('\n');
            }
            out.push_str(insertion);
            out.push('\n');
            inserted = true;
        }
    }

    if inserted {
        Ok(out)
    } else {
        Err(GenerateError::TemplateAnchorMissing(anchor))
    }
}
