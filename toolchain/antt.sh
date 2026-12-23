#!/usr/bin/env bash
set -euo pipefail

ANTT_BIN="/Users/thomasswift/.gemini/antigravity/scratch/rattle/antt/target/release/antt"
if [[ ! -x "$ANTT_BIN" ]]; then
  echo "error: antt binary not found at $ANTT_BIN" >&2
  echo "build it with: (cd /Users/thomasswift/.gemini/antigravity/scratch/rattle/antt && cargo build --release -p antt -p antt-core --config profile.release.lto=false --config profile.release.codegen-units=16)" >&2
  exit 1
fi

exec "$ANTT_BIN" "$@"
