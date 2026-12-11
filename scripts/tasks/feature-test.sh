#!/bin/sh
# Build and run the mkbox feature tests inside a platform VM.
#
# The repository is mounted into the VM and this script is invoked from it, so
# it moves to the repository root before running cargo. On Linux it installs the
# packages the bubblewrap backend needs; when cargo is missing it installs a
# Rust toolchain first.
set -eu

cd "$(dirname "$0")/../.."

if [ "$(uname -s)" = "Linux" ]; then
  apt-get update -qq
  apt-get install -y --no-install-recommends bubblewrap socat curl
  # Some kernels gate unprivileged user namespaces behind AppArmor.
  sysctl -w kernel.apparmor_restrict_unprivileged_userns=0 >/dev/null 2>&1 || true
fi

if ! command -v cargo >/dev/null 2>&1; then
  curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y
  # shellcheck source=/dev/null
  . "$HOME/.cargo/env"
fi

cargo build --all-targets --all-features
cargo test --all-targets --all-features
cargo test -p mkbox-cli --test feature_unix -- --ignored