# Build and binary size

The release `vortix` is about 4.2 MB (4,158,272 B, `aarch64-apple-darwin`, September 2026).
Measure build time and size with `scripts/bench-build.sh` on an idle machine; a parallel
build invalidates every timing.

## Profiles

`[profile.release]` uses `opt-level = "z"`, `codegen-units = 1` and fat LTO. Which build a
user gets:

| Channel | Profile |
|---|---|
| Shell installer, npm, static musl, `.deb`/`.rpm` (the cargo-dist release archives) | `dist`, which inherits `release` |
| Homebrew (homebrew-core builds from the source tarball), `cargo build --release` in a checkout | `release` |
| `cargo install vortix`, docs.rs | `crates/vortix/Cargo.toml`'s own `[profile.release]` |

Cargo ignores profiles in a workspace member, so `crates/vortix/Cargo.toml` repeats
`[profile.release]` for the crates.io build (and every build prints `profiles for the non root
package will be ignored`). **Keep the two blocks identical by hand.**

- **Building from source needs about 4 GB of memory** (or swap). The one-codegen-unit LTO
  build is OOM-killed in 2 GB with a bare `SIGKILL`.
- **Never set `panic = "abort"`.** Panics in tunnel operations and hooks are caught with
  `catch_unwind` so a process holding kill-switch state does not die.
- **Reject `lto = "thin"` in `[profile.dist]`.** `dist init` writes it back if cargo-dist is
  re-initialised; `dist` must inherit `release`.
- **`tracing-subscriber` uses `Targets`, not `EnvFilter`**, to avoid a regex engine.
  `Targets` treats an empty directive as a global `ERROR` level, so `main.rs::log_filter`
  strips empty segments; its tests hold that.

Considered and rejected: replacing `figment` (60 KB, and `VORTIX_*` override parsing would have
to be re-implemented exactly), `native-tls` instead of `rustls` (breaks the static musl
builds), and splitting the crate (the boundaries are enforced by `cargo xtask` instead).

## Size budget

`Integration / macos-release` builds `--release` on `macos-latest` and runs
`tests/integration/release_smoke.sh` with `VORTIX_SIZE_BUDGET_BYTES=7000000`; `ci-local.sh`
runs the same. No other test notices a profile regression. It also checks the version, that
`--json` keeps stdout clean, kill-switch verb parsing, and that an unprivileged launch exits 2.

When the budget trips, find out why before raising it: a reverted profile setting costs
megabytes and fails nothing else. Move the ceiling only in the commit that justifies it.

## Rendering

A dashboard frame must stay a few milliseconds in a release build, because every key, scan and
telemetry update redraws it. Wrap or lay out only what is on screen: wrapping a whole
2,000-line NetBird log on every frame once cost 46 ms (226 ms in a debug build) and made keys
lag. Measure with the two benchmarks, in release:

```bash
cargo test -p vortix --release --lib bench_ -- --ignored --nocapture
```

`bench_full_frame` renders the dashboard with a 650-network NetBird network and 2,000 events
(about 1.5–3.5 ms); `bench_tunnel_log_frame` renders a long tunnel log (under 2 ms).

## Running cost

The dashboard's work while it is open, measured on the Linux lab at 80×24 with
`scripts/bench-runtime.sh` (Linux; needs `bpftrace`, `tmux` and passwordless `sudo`):

| Dashboard | CPU | Memory | Programs run per minute |
|---|---|---|---|
| No tunnel | about 4% | 11 MB | about 120 |
| Tunnel up | about 5% | 13 MB | about 245 |

Compare a release candidate with the last release on the same machine before shipping; a jump in
programs per minute is the usual sign of a new per-check subprocess. Rules that keep it there:

- **One subprocess per check, not one per item.** The app check (every 3 s while a tunnel is up)
  asks for every remote's route in one `ip -batch` (`Routes::route_interfaces_for`) and, on Linux,
  for every socket's bound device in one `ss`; one `ip route get` per remote once quadrupled the
  programs run.
- **The eBPF probe runs inside other programs' system calls.** Its UDP hook runs on every datagram
  the machine sends, so it does only reads before its once-a-second check per program and
  destination. The drop counter runs on every freed packet, so it is attached only while the kill
  switch blocks, from the next app check on: a block-on-drop block's first seconds are not counted.
  The probe is loaded only while a tunnel is up.
  `sudo sysctl kernel.bpf_stats_enabled=1` then `sudo bpftool prog show` gives each program's
  calls and time; it measured 140 ns per UDP send and 150 ns per TCP state change.
- **Loading the probe parses the kernel's type data** (aya, several MB) even though the probe uses
  none: memory peaks at about 25 MB for a moment while it loads. On glibc builds Vortix then hands
  the freed memory back (`malloc_trim`), about 2 MB; musl builds keep it.
