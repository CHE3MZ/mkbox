#!/bin/sh
# Generate the Scoop manifest for a release.
# Usage: scoop.sh TAG DIST_DIR OUTPUT_FILE

set -eu

tag="$1"
dist="$2"
output="$3"

version="${tag#v}"
base="https://github.com/CHE3MZ/mkbox/releases/download/${tag}"

sha() {
  awk '{print $1}' "$dist/mkbox-$1.zip.sha256"
}

win_intel=$(sha x86_64-pc-windows-msvc)
win_arm=$(sha aarch64-pc-windows-msvc)

cat > "$output" <<EOF
{
    "version": "${version}",
    "description": "Sandboxing for all platforms",
    "homepage": "https://github.com/CHE3MZ/mkbox",
    "license": "MIT",
    "architecture": {
        "64bit": {
            "url": "${base}/mkbox-x86_64-pc-windows-msvc.zip",
            "hash": "${win_intel}"
        },
        "arm64": {
            "url": "${base}/mkbox-aarch64-pc-windows-msvc.zip",
            "hash": "${win_arm}"
        }
    },
    "bin": ["mkbox.exe"],
    "checkver": {
        "github": "CHE3MZ/mkbox"
    },
    "autoupdate": {
        "architecture": {
            "64bit": {
                "url": "https://github.com/CHE3MZ/mkbox/releases/download/v\$version/mkbox-x86_64-pc-windows-msvc.zip"
            },
            "arm64": {
                "url": "https://github.com/CHE3MZ/mkbox/releases/download/v\$version/mkbox-aarch64-pc-windows-msvc.zip"
            }
        }
    }
}
EOF