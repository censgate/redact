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

Local checks:

```bash
python3 scripts/ci-checks.py --validate
python3 scripts/ci-checks.py --self-test
bash scripts/check-gitleaks.sh --self-test
```
