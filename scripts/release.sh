#!/bin/sh
set -eu

# Configuration
PACKAGE="mkbox"
MANIFEST="Cargo.toml"
LOCKFILE="Cargo.lock"

# Get the new version
NEW_VERSION_WITH_V=${GITAGGER_TAG:-}
NEW_VERSION=${NEW_VERSION_WITH_V#v}

if [ -z "$NEW_VERSION_WITH_V" ]; then
	echo "Error: GITAGGER_TAG is empty. is this running as a gitagger hook?"
	exit 1
fi

case "$NEW_VERSION" in
*[!0-9.]* | .* | *.)
	echo "Error: invalid version: $NEW_VERSION"
	exit 1
	;;
esac

# Create temporary files
MANIFEST_TMP="${MANIFEST}.tmp"
LOCKFILE_TMP="${LOCKFILE}.tmp"

cleanup() {
	rm -f "$MANIFEST_TMP" "$LOCKFILE_TMP"
}

trap cleanup EXIT HUP INT TERM

# Update Cargo.toml
if ! sed -E \
	"s/^version = \"[0-9]+\.[0-9]+\.[0-9]+\"/version = \"$NEW_VERSION\"/" \
	"$MANIFEST" >"$MANIFEST_TMP"; then
	echo "Error: failed to update $MANIFEST."
	exit 1
fi

# Update only the requested package in Cargo.lock
awk -v package="$PACKAGE" -v version="$NEW_VERSION" '
    /^\[\[package\]\]/ {
        is_target = 0
    }

    $0 == "name = \"" package "\"" {
        is_target = 1
    }

    is_target && /^version = "[^"]+"$/ {
        sub(/"[^"]+"$/, "\"" version "\"")
        updated++
    }

    { print }

    END {
        if (updated != 1) {
            exit 1
        }
    }
' "$LOCKFILE" >"$LOCKFILE_TMP" || {
	echo "Error: could not find exactly one $PACKAGE package in $LOCKFILE."
	exit 1
}

# Apply changes
mv "$MANIFEST_TMP" "$MANIFEST"
mv "$LOCKFILE_TMP" "$LOCKFILE"

trap - EXIT HUP INT TERM

echo "Successfully updated $PACKAGE to version $NEW_VERSION."

# Commit release
git add "$MANIFEST" "$LOCKFILE"

git commit -m "chore: release $NEW_VERSION_WITH_V"

git push

echo "Successfully released $PACKAGE $NEW_VERSION."
