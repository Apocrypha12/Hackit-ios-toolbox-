#!/bin/bash
# tr4mpass / iOS Hacktivation Toolkit unified launcher
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
exec "$SCRIPT_DIR/hacktivation.sh" "$@"
