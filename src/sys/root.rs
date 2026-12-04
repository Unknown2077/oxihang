use std::path::{Path, PathBuf};

/// Filesystem roots for Linux `/proc` and `/sys`, overridable in tests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SysRoot {
    proc_dir: PathBuf,
    sys_dir: PathBuf,
}

impl SysRoot {
    /// Return the live system `/proc` and `/sys` roots.
    pub fn system() -> Self {
        Self {
            proc_dir: PathBuf::from("/proc"),
            sys_dir: PathBuf::from("/sys"),
        }
    }

    /// Construct a `SysRoot` rooted under a fixture base directory (`<base>/proc`, `<base>/sys`).
    pub fn from_base(base: &Path) -> Self {
        Self {
            proc_dir: base.join("proc"),
            sys_dir: base.join("sys"),
        }
    }

    /// Return `true` when rooted at the live system `/proc` and `/sys`.
    pub fn is_system(&self) -> bool {
        self.proc_dir == Path::new("/proc") && self.sys_dir == Path::new("/sys")
    }

    /// Path to the procfs directory.
    pub fn proc_dir(&self) -> &Path {
        &self.proc_dir
    }

    /// Build a path relative to procfs.
    pub fn proc_path(&self, relative: &str) -> PathBuf {
        self.proc_dir.join(relative)
    }

    /// Build a path to `/proc/<pid>/<file>`.
    pub fn pid_file(&self, pid: u32, file: &str) -> PathBuf {
        self.proc_dir.join(pid.to_string()).join(file)
    }

    /// Build a path relative to sysfs.
    pub fn sys_path(&self, relative: &str) -> PathBuf {
        self.sys_dir.join(relative)
    }
}
