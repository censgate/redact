#!/usr/bin/env bash
# Copyright 2026 Censgate LLC.
# Licensed under the Apache License, Version 2.0. See the LICENSE file
# in the project root for license information.
#
# Check published library crates against their latest crates.io release with
# cargo-semver-checks. Run before `cargo publish`; a breaking API change fails
# unless the version bump allows it.
#
# Usage: scripts/semver-check.sh [package ...]   (default: every library crate)
# Binary-only crates (redact-cli, redact-verify) and unpublished crates
# (redact-wasm) have no crates.io library baseline and are skipped.
set -euo pipefail

LIB_CRATES=(
  redact-core
  redact-ner
  redact-api
  redact-token-store
  redact-gateway
  redact-scan
)

if [ "$#" -gt 0 ]; then
  requested=("$@")
else
  requested=("${LIB_CRATES[@]}")
fi

args=()
for pkg in "${requested[@]}"; do
  for lib in "${LIB_CRATES[@]}"; do
    if [ "$pkg" = "$lib" ]; then
      args+=(-p "$pkg")
    fi
  done
done

if [ "${#args[@]}" -eq 0 ]; then
  echo "semver-check: no library crates in: ${requested[*]}; nothing to check"
  exit 0
fi

cargo semver-checks check-release "${args[@]}"
