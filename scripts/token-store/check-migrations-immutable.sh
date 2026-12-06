#!/usr/bin/env bash
# Forward-only redact-token-store migrations (ENG-268; port of censgate/platform
# scripts/check-migrations-immutable.sh): fail if a change edits, renames,
# deletes or changes the mode of the frozen v1 baseline or an existing file under
# crates/redact-token-store/migrations/, or adds a migration whose number is
# taken on, or sorts before the newest on, the base.
#
#   scripts/token-store/check-migrations-immutable.sh <base-ref> [<head-ref>]
#   scripts/token-store/check-migrations-immutable.sh --self-test
set -euo pipefail
export LC_ALL=C

DIR="crates/redact-token-store/migrations"
BASELINE="crates/redact-token-store/src/schema.sql"

check() {
  local base="$1" head="${2:-HEAD}" mb status path newest live added="" bad=0 name prefix clash
  # Immutability is judged on this branch's own changes (merge-base..head).
  # Numbering is judged against the base tip: pass live main (CI fetches it
  # fresh, so a rerun after a competing migration lands fails even on an
  # already-green PR whose checkout predates it).
  mb="$(git merge-base "$base" "$head")"
  live="$(git ls-tree --name-only "$base" "$DIR/" | sed "s#^$DIR/##" | grep -E '\.sql$' | sort || true)"
  newest="$(printf '%s\n' "$live" | tail -n 1)"
  while IFS=$'\t' read -r status path; do
    [ -n "${status:-}" ] || continue
    case "$status" in
      A)
        name="${path#"$DIR"/}"
        [[ "$name" == *.sql ]] || continue
        if [[ ! "$name" =~ ^([0-9]{6})_[a-z0-9_]+\.sql$ ]]; then
          echo "::error file=$path::migration $name must be named NNNNNN_snake_case.sql"
          bad=1
          continue
        fi
        prefix="${BASH_REMATCH[1]}"
        clash="$(printf '%s\n' "$live" | grep -E "^${prefix}_" | head -n 1 || true)"
        if [ -n "$clash" ]; then
          echo "::error file=$path::migration number $prefix is already used by $clash on $base (use the next number)"
          bad=1
        elif [ -n "$newest" ] && [[ ! "$name" > "$newest" ]]; then
          echo "::error file=$path::new migration $name must sort after $newest on $base (use the next number)"
          bad=1
        fi
        clash="$(printf '%s\n' "$added" | grep -E "^${prefix}_" | head -n 1 || true)"
        if [ -n "$clash" ]; then
          echo "::error file=$path::migration number $prefix is also used by $clash in this change"
          bad=1
        fi
        added="$added$name"$'\n'
        ;;
      *)
        echo "::error file=$path::$DIR is forward-only ($status $path). Add a new migration instead."
        bad=1
        ;;
    esac
  done < <(git diff --no-renames --name-status "$mb" "$head" -- "$DIR/")
  while IFS=$'\t' read -r status path; do
    [ -n "${status:-}" ] || continue
    [ "$status" = A ] && continue
    echo "::error file=$path::$BASELINE is the frozen v1 baseline ($status $path). Add a migration under $DIR instead."
    bad=1
  done < <(git diff --no-renames --name-status "$mb" "$head" -- "$BASELINE")
  if [ "$bad" -ne 0 ]; then
    echo "Migration immutability check failed. See crates/redact-token-store/README.md (Schema changes)." >&2
    return 1
  fi
  echo "migrations: forward-only OK (merge-base $mb, base $(git rev-parse --short "$base"))"
}

self_test() {
  local tmp
  tmp="$(mktemp -d)"
  trap 'rm -rf "$tmp"' RETURN
  (
    cd "$tmp"
    git init -q -b main
    git config user.email t@example.com
    git config user.name t
    mkdir -p "$DIR" "$(dirname "$BASELINE")"
    echo "CREATE TABLE v1();" >"$BASELINE"
    echo "CREATE TABLE a();" >"$DIR/000001_a.sql"
    echo "CREATE TABLE b();" >"$DIR/000002_b.sql"
    git add . && git commit -qm base

    expect() {
      local want="$1" label="$2"
      if check main HEAD >/dev/null 2>&1; then got=pass; else got=fail; fi
      if [ "$got" != "$want" ]; then
        echo "self-test: $label: want $want, got $got" >&2
        exit 1
      fi
      git checkout -q main
    }

    git checkout -q -b add && echo "CREATE TABLE c();" >"$DIR/000003_c.sql" && git add . && git commit -qm add
    expect pass "add next migration"
    git checkout -q -b edit && echo "-- edit" >>"$DIR/000001_a.sql" && git commit -qam edit
    expect fail "edit existing"
    git checkout -q -b del && git rm -q "$DIR/000002_b.sql" && git commit -qm del
    expect fail "delete existing"
    git checkout -q -b ren && git mv "$DIR/000002_b.sql" "$DIR/000002_bb.sql" && git commit -qm ren
    expect fail "rename existing"
    git checkout -q -b mode && chmod +x "$DIR/000001_a.sql" && git commit -qam mode
    expect fail "mode change"
    git checkout -q -b early && echo "CREATE TABLE z();" >"$DIR/000001_z.sql" && git add . && git commit -qm early
    expect fail "add out-of-order migration"
    git checkout -q -b baseline && echo "-- edit" >>"$BASELINE" && git commit -qam baseline
    expect fail "edit frozen baseline"
    git checkout -q -b baseline-del && git rm -q "$BASELINE" && git commit -qm baseline-del
    expect fail "delete frozen baseline"
    git checkout -q -b other && echo x >README && git add . && git commit -qm other
    expect pass "unrelated change"
    git checkout -q -b badname && echo "CREATE TABLE d();" >"$DIR/3_d.sql" && git add . && git commit -qm badname
    expect fail "unnumbered migration name"
    git checkout -q -b twice && echo "CREATE TABLE d();" >"$DIR/000003_d.sql" && echo "CREATE TABLE e();" >"$DIR/000003_e.sql" && git add . && git commit -qm twice
    expect fail "two new migrations share a number"

    # An already-green PR goes red on rerun once live main moves; the PR
    # branch is not rebased, as with a rerun on the original merge commit.
    git checkout -q -b green && echo "CREATE TABLE f();" >"$DIR/000003_f.sql" && git add . && git commit -qm green
    expect pass "green before main moves"
    echo "CREATE TABLE g();" >"$DIR/000003_g.sql" && git add . && git commit -qm "main: competing 000003"
    git checkout -q green
    expect fail "competing number landed on live main"
    git checkout -q -b green2 && git reset -q --hard main && echo "CREATE TABLE k();" >"$DIR/000004_k.sql" && git add . && git commit -qm green2
    expect pass "green2 before main moves"
    echo "CREATE TABLE m();" >"$DIR/000005_m.sql" && git add . && git commit -qm "main: newer 000005"
    git checkout -q green2
    expect fail "newer number landed on live main"
  )
  echo "self-test OK"
}

case "${1:-}" in
  --self-test) self_test ;;
  "") echo "usage: $0 <base-ref> [<head-ref>] | --self-test" >&2; exit 2 ;;
  *) check "$@" ;;
esac
