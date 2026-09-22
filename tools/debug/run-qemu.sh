#!/usr/bin/env bash
# Boot the seL4 product image in QEMU with the shell attached to this terminal.
#
# Thin wrapper around `just run` (see just/product.just): builds
# `build/slime-sel4-graph.elf` if needed, then execs QEMU on the pinned
# qemu-arm-virt machine with `-serial mon:stdio -nographic`, so the resident
# Slisp REPL reads and writes this terminal directly. Quit with `Ctrl-A x`.
#
# Enters the pinned Nix dev shell (`nix develop`) automatically when run
# outside one, so it works as a single command from a fresh checkout.

set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$ROOT"

if [[ -z "${IN_NIX_SHELL:-}" ]]; then
    # `--extra-experimental-features` is harmless when flakes are already
    # enabled in the user's `nix.conf` and required when they are not.
    exec nix --extra-experimental-features "nix-command flakes" develop --command just run
fi

exec just run
