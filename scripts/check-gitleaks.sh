#!/usr/bin/env bash
# Self-test for the secret and identity scan (G2/G3, intent agent-guardrails O3).
# Proves .gitleaks.toml rejects every fixture under testdata/gitleaks/fail and
# accepts every correction under testdata/gitleaks/pass, both as a commit range
# (`gitleaks git`, the CI "Scan new commits" step) and as a tree (`gitleaks
# dir`, the CI "Scan tree" step).
#
#   scripts/check-gitleaks.sh --self-test
set -euo pipefail
export LC_ALL=C

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CONFIG="${GITLEAKS_CONFIG:-$ROOT/.gitleaks.toml}"
FIXTURES="$ROOT/testdata/gitleaks"

rand_hex32() { od -An -tx1 -N16 /dev/urandom | tr -d ' \n'; }
rand_uuid() {
  local h
  h="$(rand_hex32)"
  printf '%s-%s-4%s-a%s-%s' "${h:0:8}" "${h:8:4}" "${h:13:3}" "${h:17:3}" "${h:20:12}"
}
rand_alnum36() { head -c 256 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | cut -c1-36; }

# render <template> <out>: fill placeholders with fresh random values so the
# repo never holds a real-looking secret or ID.
render() {
  local line
  : >"$2"
  while IFS= read -r line || [ -n "$line" ]; do
    while [[ "$line" == *"{{HEX32}}"* ]]; do line="${line/"{{HEX32}}"/$(rand_hex32)}"; done
    while [[ "$line" == *"{{UUID}}"* ]]; do line="${line/"{{UUID}}"/$(rand_uuid)}"; done
    while [[ "$line" == *"{{ALNUM36}}"* ]]; do line="${line/"{{ALNUM36}}"/$(rand_alnum36)}"; done
    printf '%s\n' "$line" >>"$2"
  done <"$1"
}

# scan <mode> <case-dir> <report>: exit status of gitleaks in that mode.
scan() {
  local mode="$1" dir="$2" report="$3" rc=0
  case "$mode" in
    dir)
      gitleaks dir --config "$CONFIG" --redact --no-banner --log-level error \
        --report-format json --report-path "$report" --exit-code 1 "$dir/tree" || rc=$?
      ;;
    git)
      gitleaks git --config "$CONFIG" --redact --no-banner --log-level error \
        --report-format json --report-path "$report" --exit-code 1 \
        --log-opts="--no-merges base..HEAD" "$dir/tree" || rc=$?
      ;;
  esac
  return "$rc"
}

# prepare <src> <case-dir>: a repo whose `base` commit is empty and whose HEAD
# adds the rendered fixture.
prepare() {
  local src="$1" dir="$2" name
  name="$(basename "$src" .tmpl)"
  mkdir -p "$dir/tree"
  git -C "$dir/tree" init -q -b main
  git -C "$dir/tree" -c user.email=t@example.com -c user.name=t commit -q --allow-empty -m base
  git -C "$dir/tree" tag base
  if [[ "$src" == *.tmpl ]]; then render "$src" "$dir/tree/$name"; else cp "$src" "$dir/tree/$name"; fi
  git -C "$dir/tree" add "$name"
  git -C "$dir/tree" -c user.email=t@example.com -c user.name=t commit -q -m fixture
}

self_test() {
  command -v gitleaks >/dev/null || { echo "self-test: gitleaks not installed" >&2; return 1; }
  local tmp failures=0 cases=0 src want mode rc dir report
  tmp="$(mktemp -d)"
  trap 'rm -rf "$tmp"' RETURN

  shopt -s nullglob
  local fail=("$FIXTURES"/fail/*.tmpl) pass=("$FIXTURES"/pass/*)
  if [ "${#fail[@]}" -eq 0 ] || [ "${#pass[@]}" -eq 0 ]; then
    echo "self-test: missing fixtures under $FIXTURES" >&2
    return 1
  fi

  for src in "${fail[@]}"; do
    want="$(sed -n 's/.*gitleaks-expect: *\([A-Za-z0-9_-]*\).*/\1/p' "$src" | head -n 1)"
    if [ -z "$want" ]; then
      echo "self-test: $(basename "$src"): no gitleaks-expect line" >&2
      failures=$((failures + 1))
      continue
    fi
    dir="$tmp/fail-$(basename "$src")"
    prepare "$src" "$dir"
    for mode in git dir; do
      cases=$((cases + 1))
      report="$dir/$mode.json"
      rc=0; scan "$mode" "$dir" "$report" || rc=$?
      if [ "$rc" -ne 1 ]; then
        echo "self-test: fail/$(basename "$src") ($mode): want rejection by $want, gitleaks exit $rc" >&2
        failures=$((failures + 1))
      elif ! grep -q "\"RuleID\": \"$want\"" "$report"; then
        echo "self-test: fail/$(basename "$src") ($mode): rejected, but not by $want" >&2
        failures=$((failures + 1))
      else
        echo "ok   fail/$(basename "$src") ($mode): rejected by $want"
      fi
    done
  done

  for src in "${pass[@]}"; do
    dir="$tmp/pass-$(basename "$src")"
    prepare "$src" "$dir"
    for mode in git dir; do
      cases=$((cases + 1))
      rc=0; scan "$mode" "$dir" "$dir/$mode.json" || rc=$?
      if [ "$rc" -ne 0 ]; then
        echo "self-test: pass/$(basename "$src") ($mode): want no findings, gitleaks exit $rc" >&2
        failures=$((failures + 1))
      else
        echo "ok   pass/$(basename "$src") ($mode): no findings"
      fi
    done
  done

  if [ "$failures" -ne 0 ]; then
    echo "gitleaks self-test failed: $failures of $cases cases. See .gitleaks.toml and testdata/gitleaks/README.md." >&2
    return 1
  fi
  echo "gitleaks self-test OK ($cases cases)"
}

case "${1:-}" in
  --self-test) self_test ;;
  *) echo "usage: $0 --self-test" >&2; exit 2 ;;
esac
