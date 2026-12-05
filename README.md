# oxihang

Lightweight Linux low-memory and OOM prevention daemon written in pure Rust, inspired by [`hakavlad/nohang`](https://github.com/hakavlad/nohang).

## Features
- **Tiny native Rust binary** (dynamically linked against glibc/libgcc, ~2.0 MiB stripped LTO release binary, ~2.5–4.0 MiB resident memory / `VmRSS`) with `mlockall(MCL_CURRENT | MCL_FUTURE | MCL_ONFAULT)` (reserves virtual `VmLck` on-fault without faulting unused pages) and persistent `/proc` file handles.
- **Full `nohang.conf` compatibility** (`@BADNESS_ADJ_RE_*`, `@SOFT_ACTION_RE_*`, `@check_kmsg`, `%` and `M` thresholds, PSI and zram settings) plus built-in host-aware config generation (`--generate-config`).
- **Multi-signal pressure detection**: RAM (`MemAvailable` + ZFS ARC reclaimable), Swap (`SwapFree`), Zram (`mm_stat` / `mem_used_total`), and Linux PSI (`/proc/pressure/memory` when swap is present, `SwapTotal > 0`) with sustained duration tracking.
- **Race-free victim signaling**: Tracks victims by `(pid, starttime)` and signals via `pidfd_open` + `pidfd_send_signal` (falling back to verified `kill(2)` on older kernels), escalating `SIGTERM` -> `SIGKILL` after `max_soft_exit_time`.
- **Kernel OOM watcher (`@check_kmsg`)**: Non-blocking `/dev/kmsg` reader thread with lock-free atomic timestamps preventing duplicate kills right after a kernel OOM event.
- **Safe custom action runner**: Direct `argv` execution (no `/bin/sh` shell invocation) with bounded worker threads, process-group isolation, and hard timeouts for `@SOFT_ACTION_RE_*` and `post_kill_exe` (supporting `$PID`, `$NAME`, `$SERVICE`) plus `warning_exe` (literal command without victim placeholders).
- **Zero-dependency desktop pop-ups**: Pure-Rust `org.freedesktop.Notifications.Notify` client over Unix D-Bus sockets (path and abstract sockets) supporting both **Wayland** and **X11** without `sudo`, `doas`, `notify-send`, or `zbus`.

## Requirements

- Linux 3.14+ (`MemAvailable` in `/proc/meminfo`; Linux 4.20+ for PSI, 5.3+ for `pidfd_open` / `pidfd_send_signal`)
- Rust 1.88+ (to build from source)

## Build

```bash
cargo build --release
```

## CLI Usage

```bash
# Generate a host-tuned config (auto-detects zram, PSI, and active desktop session)
./target/release/oxihang --generate-config
./target/release/oxihang --generate-config desktop -c /tmp/oxihang-desktop.conf

# Validate configuration (-c PATH, -c=PATH, -cPATH, --config PATH, or --config=PATH)
./target/release/oxihang --check --config=config/oxihang.conf
./target/release/oxihang --check -c config/oxihang-desktop.conf

# Inspect scored process table
./target/release/oxihang --tasks -c config/oxihang.conf

# Run monitor in safe dry-run mode (no signals, external commands, or desktop notifications sent)
./target/release/oxihang --monitor --dry-run -c config/oxihang-desktop.conf

# Run live daemon
sudo ./target/release/oxihang --monitor -c config/oxihang-desktop.conf
```

## Systemd Installation

Two mutually conflicting hardened service units (`OOMScoreAdjust=-1000`, `OOMPolicy=continue`, `ManagedOOMPreference=omit`, `MemoryMax=64M`, `MemorySwapMax=0`, `TasksMax=64`, `ProtectSystem=strict`, minimal capability set) are provided in `systemd/`:
- `systemd/oxihang-desktop.service`: desktop profile (preserves `/tmp` access for X11 `dbus-launch` sockets).
- `systemd/oxihang.service`: headless/server profile (adds `PrivateTmp=true`).

```bash
sudo install -Dm755 target/release/oxihang /usr/local/bin/oxihang
sudo install -Dm644 config/oxihang.conf /etc/oxihang/oxihang.conf
sudo install -Dm644 config/oxihang-desktop.conf /etc/oxihang/oxihang-desktop.conf

# Enable ONE of the two profiles (desktop example shown):
sudo install -Dm644 systemd/oxihang-desktop.service /etc/systemd/system/oxihang-desktop.service
# For headless/server systems, install systemd/oxihang.service instead.
sudo systemctl daemon-reload
sudo systemctl enable --now oxihang-desktop.service
```

> **Note on zram:** On systems whose swap is backed primarily by zram, consider setting `zram_checking_enabled = True` so low-memory pressure is still caught when `SwapFree` stays above its threshold.

> **Note on `systemd-oomd`:** Both units set `ManagedOOMPreference=omit` so `systemd-oomd` will not kill `oxihang` itself. If `systemd-oomd` is active on your system and you want `oxihang` to be the sole low-memory handler, consider disabling `systemd-oomd` or tuning thresholds to avoid competing kills.

## License

MIT — see [LICENSE](LICENSE).
