# syntax=docker/dockerfile:1
#
# The Nix dev shell as a container image, for hosts without Nix and for CI
# runners that start every job with an empty store. The image holds the dev
# shell's closure, both pinned Rust toolchains, and the locked crates; it holds
# no source. Mount a checkout at /work and run `nix develop` there.
#
# Build from the repository root (BuildKit), with submodules checked out:
#   docker build -f .github/docker/slime-dev.Dockerfile -t slime-dev .
#
# The dev shell depends only on the flake inputs, so a checkout whose
# `flake.lock`, `flake.nix`, `nix/`, and `sel4/pins.toml` match the image's
# enters the shell without downloading. A changed lockfile still works; it
# downloads the difference.
FROM nixos/nix:2.35.1

# The image build runs without the Nix sandbox: a container build step has no
# user namespaces to give it. A mounted checkout belongs to the host user, so
# Git (and the flake's git+file fetch) must accept it as root.
RUN printf '%s\n' \
      'experimental-features = nix-command flakes' \
      'sandbox = false' \
      'keep-env-derivations = true' \
      'keep-outputs = true' >> /etc/nix/nix.conf \
 && git config --global --add safe.directory '*'

# The source is bind-mounted, not copied, so no layer keeps it. The profile is
# a garbage-collector root for the dev shell's closure.
RUN --mount=type=bind,target=/src,rw \
    cd /src && nix develop --profile /nix/var/nix/profiles/slime-dev --command just --version

# `scripts/build/build-sel4.py` builds `--locked --offline`, so the crate cache
# is part of the environment. Same manifests as `.github/actions/slime-env`.
RUN --mount=type=bind,target=/src,rw \
    cd /src && set -eu; \
    toolchain="$(nix develop --command python3 -c "import pathlib,tomllib; print(tomllib.loads(pathlib.Path('sel4/pins.toml').read_text())['rust_sel4']['toolchain'])")"; \
    for manifest in Cargo.toml components/root-child/Cargo.toml deps/rust-sel4/Cargo.toml \
        deps/rust-sel4-bcm2712-rpi5/Cargo.toml deps/rust-sel4-cv1800b-duo/Cargo.toml; do \
      nix develop --command cargo fetch --locked --manifest-path "$manifest"; \
      RUSTUP_TOOLCHAIN="$toolchain" nix develop --command cargo fetch --locked --manifest-path "$manifest"; \
    done; \
    for tc in "$toolchain" ""; do \
      sysroot="$(RUSTUP_TOOLCHAIN="$tc" nix develop --command rustc --print sysroot | tail -1)"; \
      RUSTUP_TOOLCHAIN="$tc" nix develop --command cargo fetch --locked \
        --manifest-path "$sysroot/lib/rustlib/src/rust/library/Cargo.toml"; \
    done

WORKDIR /work
CMD ["nix", "develop"]
