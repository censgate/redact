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

## Weekday merge guard

Redact work is not done Monday to Friday 08:00-17:00 America/Chicago. The
`weekday-merge-guard / Weekday merge guard` job reads the clock in that zone.
On `merge_group` it fails inside the window; on `pull_request` it only
reports. A pull request status check cannot enforce the window on its own: it
runs when the pull request is opened or updated and goes stale while the pull
request waits, whereas a `merge_group` run starts when the merge queue
processes the entry, shortly before the merge. The clock is read when the
job runs, so a queue entry whose other required checks finish after 08:00 can
still merge just inside the window.

The job is a merge gate only when a merge queue is enabled on the main ruleset
and the job is a required status check there. A merge queue also needs every
other required check to run on `merge_group`; no workflow here does yet, so
enable the queue only after adding that trigger. Local merge tooling should
refuse the same window as a second layer.

Local checks:

```bash
python3 scripts/ci-checks.py --validate
python3 scripts/ci-checks.py --self-test
bash scripts/check-gitleaks.sh --self-test
```
