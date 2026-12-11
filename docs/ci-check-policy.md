# CI check policy

Policy data lives in `.github/ci-checks.json` and is enforced by
`scripts/ci-checks.py`.

## Classification

- Every job in `.github/workflows/` is listed under `checks` with a
  `classification` and an `owner`. A new, renamed or deleted job without a
  matching entry fails `guardrails / ci-checks`.
- `blocking` is the default. `advisory` and `internal` are downgrades: each
  needs `"class": "policy"` and a `reason` so it goes through elevated review.
  A downgrade without the policy class fails validation.
- Every step with a `continue-on-error` value other than literal `false`
  (including `true`, strings such as `yes`/`on`/`"false"`, or expressions) is
  listed under `advisory_steps` as `non-blocking` with an owner and reason.
  Job-level `continue-on-error` values other than literal `false` are rejected.

## Bounded rerun

Test steps run through `scripts/ci-checks.py run --name NAME -- CMD`:

- A failed command is rerun exactly once (`rerun.max_reruns: 1`), on the same
  commit, tracked diff and untracked files. If the checkout changed, the check
  fails closed without a rerun.
- Fail then pass is reported as flaky and never passes quietly: it emits a
  warning annotation, writes a job summary with the first-attempt failure tail,
  and uploads `report.json`, `first.log`, and `rerun.log` as a 90-day workflow
  artifact so nondeterministic detector regressions remain visible and
  auditable.
- Fail twice blocks.

## Base-ref execution on pull requests

- On `pull_request` events, both `.github/workflows/ci.yml` (rerun wrapper) and
  `.github/workflows/guardrails.yml` (policy validator) fetch and execute
  `scripts/ci-checks.py` from `github.event.pull_request.base.sha`, preventing
  a PR from weakening the checker script to bypass its own gate.
- Workflow YAML files themselves execute from the PR head under GitHub Actions
  `pull_request` semantics (we intentionally do not use `pull_request_target`
  when executing untrusted PR code); workflow and policy edits are protected by
  `CODEOWNERS` and branch protection.

## Public PR hygiene

This repository is public: pull request titles, bodies and commit messages
become public history, and squash merges reuse them. The
`public-pr-hygiene / Public PR hygiene` check fails when any of the title, the
body or a commit message contains a private tracker id (`ENG-` followed by
digits) or an agent tool banner (`devin-bot-banner`, `app.devin.ai` links,
Cursor agent links, "Generated with Claude Code"). It reads the current title and
body and the commit messages from the API only, never checks out pull request code, and reports the
source and line, not the matched text. Dependabot pull request bodies and
commit messages are copied dependency changelogs and are not scanned (the
title is). It fails closed above 250 commits (the API listing limit). On `merge_group` it
scans the queued head commit message, a partial check of what will land.

To fix a failure, edit the title or body, or amend the commit message and
force-push. The check is only a merge gate once it is added to the main
ruleset's required status checks.

## Token-store migration safety

`token-store.yml/migration-safety` is a blocking job. It does not apply SQL.
It refuses schema changes that would collide with live `main` or take unsafe
locks on the hash-partitioned token-store tables.

On every run:

1. Both checkers self-test (`check-migrations-immutable.sh --self-test` and
   `check-migration-safety.py --self-test`). A broken checker fails closed.
2. `scripts/token-store/check-migrations-immutable.sh` treats
   `crates/redact-token-store/src/schema.sql` as a frozen v1 baseline. Editing,
   renaming, deleting, or changing the mode of the baseline or of any already
   merged file under `crates/redact-token-store/migrations/` fails. New files
   must be named `NNNNNN_snake_case.sql`.
3. Numbering is judged against the **live base tip**, not the merge-base. On
   `pull_request` the job refetches `github.base_ref`. A new number must be
   unused on that tip and sort after its newest file; two new files may not
   share a number. Rerunning an already-green PR fails once a competing number
   lands on the base.
4. `scripts/token-store/check-migration-safety.py` lints only newly added
   migrations (MIG001–MIG007): non-zero `SET LOCAL lock_timeout` and
   `statement_timeout` first; indexes on existing tables prebuilt
   `CONCURRENTLY` by a `prebuilt-by` script (partitioned parents need
   per-partition `<index>_<partition>` builds; the parent `CREATE INDEX`
   attaches them); no `CONCURRENTLY` inside the migration transaction;
   `SET NOT NULL` only after an earlier validated `CHECK … NOT VALID`;
   `NOT NULL` columns need a constant default; volatile defaults are rejected.

Failure modes:

- No new migrations and an untouched baseline: pass (today's tree).
- Edit of `src/schema.sql` or of a merged migration: fail, add a new file.
- Number already on live main, not after main's newest file, or duplicated in
  the PR: fail, take the next unused number.
- New SQL that violates MIG001–MIG007: fail with that rule on the file/line.
- Self-test fixture drift or a missing fail fixture for a rule: fail, even if
  the PR adds no migrations.
- On `push` to `main`, if `github.event.before` is missing the job falls back
  to `HEAD~1` and only sees the last commit.

The contract job (`test-local.py`) still applies the baseline, then each
numbered file with `psql --single-transaction`, against real Postgres. That is
apply-order coverage, not a substitute for the numbering or lock lint.

Local checks:

```bash
python3 scripts/ci-checks.py --validate
python3 scripts/ci-checks.py --self-test
bash scripts/check-gitleaks.sh --self-test
bash scripts/token-store/check-migrations-immutable.sh --self-test
python3 scripts/token-store/check-migration-safety.py --self-test
python3 scripts/merge-discipline.py --self-test
```

## Merge discipline

`merge-discipline.yml/merge-discipline` is a blocking job. Rules and mode live
in `.github/merge-discipline.json`. With `"mode": "report"`, findings are
warnings and the check still passes.

**MD-REVIEWER** (report-only today) flags:

- An `APPROVED` or `CHANGES_REQUESTED` review from the PR author
- An `APPROVED` or `CHANGES_REQUESTED` review from an authoring identity
  (`reviewer.authoring`)
- An `APPROVED` or `CHANGES_REQUESTED` review from a login ending in `[bot]`
  that is not listed in `reviewer.apps`, with or without the reviewer marker
- Any review whose body carries the reviewer marker unless the login is in
  `reviewer.apps`

Logins in `reviewer.apps` still count. Human (non-`[bot]`) reviews from
accounts on neither list are allowed, including maintainers. The rule does
not flag every review that is not a reviewer App.

Self-test (48 cases in `testdata/merge-discipline/cases.json`):

```bash
python3 scripts/merge-discipline.py --self-test
```
