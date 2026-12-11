#!/bin/sh
# Run the macOS feature tests in a throwaway Tart VM.
#
# The host repository is shared into the guest and the tests run there. The VM is
# always stopped and deleted, while the large base image stays cached.
set -eu

REPO_ROOT=$(cd "$(dirname "$0")/../.." && pwd)
IMAGE="${MKBOX_MACOS_IMAGE:-ghcr.io/cirruslabs/macos-sequoia-base:latest}"
NAME="mkbox-platform-test-$(openssl rand -hex 4)"

cleanup() {
  tart stop "$NAME" >/dev/null 2>&1 || true
  tart delete "$NAME" >/dev/null 2>&1 || true
}
trap cleanup EXIT INT TERM

tart clone "$IMAGE" "$NAME"
tart run "$NAME" --no-graphics --dir "mkbox:$REPO_ROOT" >/dev/null 2>&1 &

# Wait up to two minutes for the guest agent to answer.
i=0
while [ "$i" -lt 60 ]; do
  if tart exec "$NAME" true >/dev/null 2>&1; then
    break
  fi
  i=$((i + 1))
  sleep 2
done
if ! tart exec "$NAME" true >/dev/null 2>&1; then
  echo "the macOS guest did not answer in time" >&2
  exit 1
fi

tart exec "$NAME" env CARGO_TARGET_DIR=/Users/admin/.mkbox-target \
  sh "/Volumes/My Shared Files/mkbox/scripts/tasks/feature-test.sh"