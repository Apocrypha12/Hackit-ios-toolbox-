#!/usr/bin/env bash
# Lint all Bash scripts in the project using ShellCheck
# Exits with non‑zero if any warnings/errors are found
set -euo pipefail

# Find all .sh files (including those in subdirectories)
sh_files=$(git ls-files "*.sh" || find . -type f -name "*.sh")

if [ -z "$sh_files" ]; then
  echo "No shell scripts found to lint."
  exit 0
fi

echo "Running ShellCheck on $sh_files..."
# Use the .shellcheckrc config if present
shellcheck -x $sh_files

echo "ShellCheck passed with no issues."
