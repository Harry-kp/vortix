#!/bin/bash
# Rebuild the eBPF probe Vortix embeds on Linux, after changing crates/vortix-probe.
# Needs rustup and bpf-linker 0.11.1; CI's "eBPF probe" job runs this and fails if
# the committed object differs.
set -euo pipefail
cd "$(dirname "$0")/../crates/vortix-probe"
RUSTC_WRAPPER= cargo build --release
cp target/bpfel-unknown-none/release/vortix-probe ../vortix/src/linux/connects.bpf.o
