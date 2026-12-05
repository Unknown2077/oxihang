use std::ffi::{OsStr, OsString};
use std::os::unix::ffi::OsStrExt;
use std::path::PathBuf;

use thiserror::Error;

/// Help output printed for `-h` / `--help` and invalid CLI usage.
pub const HELP_TEXT: &str = "\
usage: oxihang [-h|--help] [-v|--version] [-c|--config CONFIG]
               [--check] [--monitor [--dry-run]] [--tasks]
               [--generate-config [auto|default|desktop]]

options:
  -h, --help            show this help message and exit
  -v, --version         show version and exit
  -c CONFIG, --config CONFIG
                        path to the config file (-c=CONFIG, -cCONFIG, --config=CONFIG also accepted;
                        optional output path with --generate-config)
  --check               validate and display the configuration and exit
  --monitor             start memory pressure monitoring
  --dry-run             log actions without sending signals or running commands/notifications (only valid with --monitor)
  --tasks               show scored process table and exit
  --generate-config [auto|default|desktop]
                        generate a host-tuned config to stdout (or -c PATH, refusing to overwrite
                        an existing path; --generate-config=PROFILE also accepted) and exit";

/// Version string printed for `-v` / `--version`.
pub const VERSION_STRING: &str = concat!("oxihang ", env!("CARGO_PKG_VERSION"));

/// Profile selection for `--generate-config`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GenerateProfile {
    Auto,
    Default,
    Desktop,
}

impl GenerateProfile {
    /// Parse a `--generate-config` profile name (`auto`, `default`, or `desktop`).
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "auto" => Some(Self::Auto),
            "default" => Some(Self::Default),
            "desktop" => Some(Self::Desktop),
            _ => None,
        }
    }

    /// Canonical profile label.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Default => "default",
            Self::Desktop => "desktop",
        }
    }
}

/// Parsed command-line action.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CliAction {
    Help,
    Version,
    Check {
        config_path: PathBuf,
    },
    Tasks {
        config_path: PathBuf,
    },
    Monitor {
        config_path: PathBuf,
        dry_run: bool,
    },
    GenerateConfig {
        profile: GenerateProfile,
        output_path: Option<PathBuf>,
    },
}

/// Errors produced during command-line parsing.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum CliError {
    #[error("invalid input: missing CLI options")]
    MissingOptions,
    #[error("missing path after {0}")]
    MissingConfigPath(String),
    #[error("missing required -c/--config CONFIG option")]
    MissingConfigOption,
    #[error("duplicate -c/--config option")]
    DuplicateConfigOption,
    #[error("duplicate {0} option")]
    DuplicateFlag(String),
    #[error("missing action flag (--check, --tasks, --monitor, or --generate-config)")]
    MissingMode,
    #[error(
        "multiple action flags specified; choose only one of --check, --tasks, --monitor, --generate-config"
    )]
    ConflictingModes,
    #[error("--dry-run can only be used together with --monitor")]
    DryRunWithoutMonitor,
    #[error("invalid --generate-config profile '{0}': expected auto, default, or desktop")]
    InvalidGenerateProfile(String),
    #[error("unexpected arguments with {0}")]
    UnexpectedArguments(String),
    #[error("unknown or unexpected argument: {0}")]
    UnexpectedArg(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    Check,
    Tasks,
    Monitor,
    GenerateConfig(GenerateProfile),
}

impl Mode {
    fn flag(self) -> &'static str {
        match self {
            Self::Check => "--check",
            Self::Tasks => "--tasks",
            Self::Monitor => "--monitor",
            Self::GenerateConfig(_) => "--generate-config",
        }
    }
}

fn is_known_flag(arg: &str) -> bool {
    matches!(
        arg,
        "-h" | "--help"
            | "-v"
            | "--version"
            | "-c"
            | "--config"
            | "--check"
            | "--tasks"
            | "--monitor"
            | "--dry-run"
            | "--generate-config"
    )
}

fn ensure_mode_slot(slot: &Option<Mode>, flag: &'static str) -> Result<(), CliError> {
    if let Some(prev) = *slot {
        if prev.flag() == flag {
            return Err(CliError::DuplicateFlag(flag.to_owned()));
        }
        return Err(CliError::ConflictingModes);
    }
    Ok(())
}

fn set_mode(slot: &mut Option<Mode>, next: Mode) -> Result<(), CliError> {
    ensure_mode_slot(slot, next.flag())?;
    *slot = Some(next);
    Ok(())
}

fn parse_inline_config_arg(arg: &OsStr) -> Option<Result<PathBuf, CliError>> {
    let bytes = arg.as_bytes();
    if let Some(rest) = bytes.strip_prefix(b"--config=") {
        return Some(if rest.is_empty() {
            Err(CliError::MissingConfigPath("--config".to_owned()))
        } else {
            Ok(PathBuf::from(OsStr::from_bytes(rest)))
        });
    }
    if let Some(rest) = bytes.strip_prefix(b"-c=") {
        return Some(if rest.is_empty() {
            Err(CliError::MissingConfigPath("-c".to_owned()))
        } else {
            Ok(PathBuf::from(OsStr::from_bytes(rest)))
        });
    }
    if let Some(rest) = bytes.strip_prefix(b"-c")
        && !rest.is_empty()
    {
        return Some(Ok(PathBuf::from(OsStr::from_bytes(rest))));
    }
    None
}

/// Parse command-line arguments (excluding the program name), preserving non-UTF-8 paths.
pub fn parse_args<I, S>(args: I) -> Result<CliAction, CliError>
where
    I: IntoIterator<Item = S>,
    S: Into<OsString>,
{
    let items: Vec<OsString> = args.into_iter().map(Into::into).collect();
    if items.is_empty() {
        return Err(CliError::MissingOptions);
    }

    if items
        .iter()
        .any(|arg| matches!(arg.to_str(), Some("-h" | "--help")))
    {
        return Ok(CliAction::Help);
    }

    if items.len() == 1 && matches!(items[0].to_str(), Some("-v" | "--version")) {
        return Ok(CliAction::Version);
    }

    let mut config_path: Option<PathBuf> = None;
    let mut mode: Option<Mode> = None;
    let mut dry_run = false;

    let mut idx = 0usize;
    while idx < items.len() {
        let arg = &items[idx];
        if let Some(parsed) = parse_inline_config_arg(arg) {
            if config_path.is_some() {
                return Err(CliError::DuplicateConfigOption);
            }
            config_path = Some(parsed?);
            idx += 1;
            continue;
        }

        if let Some(raw_bytes) = arg.as_bytes().strip_prefix(b"--generate-config=") {
            ensure_mode_slot(&mode, "--generate-config")?;
            let raw_profile = String::from_utf8_lossy(raw_bytes);
            let profile = GenerateProfile::parse(&raw_profile)
                .ok_or_else(|| CliError::InvalidGenerateProfile(raw_profile.into_owned()))?;
            set_mode(&mut mode, Mode::GenerateConfig(profile))?;
            idx += 1;
            continue;
        }

        let Some(arg_str) = arg.to_str() else {
            return Err(CliError::UnexpectedArg(arg.to_string_lossy().into_owned()));
        };

        match arg_str {
            "-v" | "--version" => {
                return Err(CliError::UnexpectedArguments(arg_str.to_owned()));
            }
            "-c" | "--config" => {
                if config_path.is_some() {
                    return Err(CliError::DuplicateConfigOption);
                }
                let next = items
                    .get(idx + 1)
                    .ok_or_else(|| CliError::MissingConfigPath(arg_str.to_owned()))?;
                let next_bytes = next.as_bytes();
                if next_bytes.is_empty()
                    || next_bytes.starts_with(b"--config=")
                    || next_bytes.starts_with(b"-c=")
                    || next_bytes.starts_with(b"--generate-config=")
                    || next.to_str().is_some_and(is_known_flag)
                {
                    return Err(CliError::MissingConfigPath(arg_str.to_owned()));
                }
                config_path = Some(PathBuf::from(next));
                idx += 2;
                continue;
            }
            "--check" => set_mode(&mut mode, Mode::Check)?,
            "--tasks" => set_mode(&mut mode, Mode::Tasks)?,
            "--monitor" => set_mode(&mut mode, Mode::Monitor)?,
            "--generate-config" => {
                ensure_mode_slot(&mode, "--generate-config")?;
                let mut profile = GenerateProfile::Auto;
                if let Some(next) = items.get(idx + 1)
                    && !next.as_bytes().starts_with(b"-")
                {
                    let raw = next.to_string_lossy();
                    profile = GenerateProfile::parse(&raw)
                        .ok_or_else(|| CliError::InvalidGenerateProfile(raw.into_owned()))?;
                    idx += 1;
                }
                set_mode(&mut mode, Mode::GenerateConfig(profile))?;
            }
            "--dry-run" => {
                if dry_run {
                    return Err(CliError::DuplicateFlag("--dry-run".to_owned()));
                }
                dry_run = true;
            }
            _ => return Err(CliError::UnexpectedArg(arg_str.to_owned())),
        }
        idx += 1;
    }

    let chosen_mode = mode.ok_or(CliError::MissingMode)?;

    if dry_run && chosen_mode != Mode::Monitor {
        return Err(CliError::DryRunWithoutMonitor);
    }

    match chosen_mode {
        Mode::GenerateConfig(profile) => Ok(CliAction::GenerateConfig {
            profile,
            output_path: config_path,
        }),
        Mode::Check => Ok(CliAction::Check {
            config_path: config_path.ok_or(CliError::MissingConfigOption)?,
        }),
        Mode::Tasks => Ok(CliAction::Tasks {
            config_path: config_path.ok_or(CliError::MissingConfigOption)?,
        }),
        Mode::Monitor => Ok(CliAction::Monitor {
            config_path: config_path.ok_or(CliError::MissingConfigOption)?,
            dry_run,
        }),
    }
}
