#!/usr/bin/env bash
# Wrapper: Stalwart settings are reconciled via its JMAP-style API, not a TOML
# file. Logic lives in configure_stalwart.py (see mail/RUNBOOK-mx1-provision.md).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

python3 "$SCRIPT_DIR/configure_stalwart.py"
