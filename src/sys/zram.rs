use std::fs;
use std::path::Path;

use crate::sys::root::SysRoot;

/// Sum `mem_used_total` across all `/sys/block/zram*` devices, returning KiB.
pub fn read_zram_used_kib(root: &SysRoot) -> u64 {
    let block_dir = root.sys_path("block");
    let Ok(entries) = fs::read_dir(&block_dir) else {
        return 0;
    };

    let mut total_bytes: u64 = 0;
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if !name_str.starts_with("zram") {
            continue;
        }
        if let Some(bytes) = read_device_zram_bytes(&entry.path()) {
            total_bytes = total_bytes.saturating_add(bytes);
        }
    }

    total_bytes / 1024
}

fn read_device_zram_bytes(device_dir: &Path) -> Option<u64> {
    if let Ok(mm_stat) = fs::read_to_string(device_dir.join("mm_stat"))
        && let Some(col) = mm_stat.split_ascii_whitespace().nth(2)
        && let Ok(bytes) = col.parse::<u64>()
    {
        return Some(bytes);
    }

    if let Ok(legacy) = fs::read_to_string(device_dir.join("mem_used_total"))
        && let Ok(bytes) = legacy.trim().parse::<u64>()
    {
        return Some(bytes);
    }

    None
}
