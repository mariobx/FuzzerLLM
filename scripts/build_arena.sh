#!/usr/bin/env bash

set -euo pipefail

# Resolve REPO_ROOT relative to script location
REPO_ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)

# Default flags
SKIP_WEB=false
DEBUG_MODE=false

usage() {
    cat <<EOF
Usage: $(basename "$0") [OPTIONS]

Builds the Arena SPA (React) and Rust binaries.

Options:
  --skip-web    Skip the npm build process for the web frontend.
  --debug       Build Rust binaries in debug mode instead of --release.
  --help        Display this help message.
EOF
}

# Parse arguments
while [[ $# -gt 0 ]]; do
    case "$1" in
        --skip-web) SKIP_WEB=true; shift ;;
        --debug)    DEBUG_MODE=true; shift ;;
        --help)     usage; exit 0 ;;
        *)          echo "Unknown option: $1" >&2; usage; exit 1 ;;
    esac
done

# Check dependencies
check_tool() {
    if ! command -v "$1" >/dev/null 2>&1; then
        echo "Error: '$1' is not installed." >&2
        echo "Hint: Please install '$1' to proceed." >&2
        exit 1
    fi
}

if [ "$SKIP_WEB" = false ]; then
    check_tool "npm"
fi
check_tool "cargo"
check_tool "rustc"

# 1. Build Web SPA
if [ "$SKIP_WEB" = false ]; then
    echo "--- Building Web SPA ---"
    cd "$REPO_ROOT/arena/web"
    if [ -f "package-lock.json" ]; then
        npm ci --no-audit --no-fund
    else
        npm install
    fi
    npm run typecheck
    npm run build
else
    echo "--- Skipping Web SPA build ---"
fi

# 2. Build Rust Binaries
echo "--- Building Rust Binaries ---"
cd "$REPO_ROOT/arena"

CARGO_FLAGS="--bin fuzzerllm-arena --bin arena-agent"
if [ "$DEBUG_MODE" = true ]; then
    echo "Mode: Debug"
    cargo build $CARGO_FLAGS
else
    echo "Mode: Release"
    cargo build --release $CARGO_FLAGS
fi

# 3. Verification
echo "--- Verifying Artifacts ---"
BIN_DIR="target/debug"
[ "$DEBUG_MODE" = false ] && BIN_DIR="target/release"

BINARIES=("fuzzerllm-arena" "arena-agent")

for bin in "${BINARIES[@]}"; do
    BIN_PATH="$REPO_ROOT/arena/$BIN_DIR/$bin"
    if [ -f "$BIN_PATH" ]; then
        echo "Found: $bin"
        ls -lh "$BIN_PATH"
        "$BIN_PATH" --version || echo "Warning: Could not run --version"
    else
        echo "Error: Binary not found at $BIN_PATH" >&2
        exit 1
    fi
done

echo "Build successful!"
