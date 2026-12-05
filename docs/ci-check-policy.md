# CI check policy

Same policy as censgate/platform `docs/ci-check-policy.md` (agent-guardrails
O6, ENG-285). Policy data: `.github/ci-checks.json`. Checker:
`scripts/ci-checks.py` (canonical copy in censgate/redact, byte-identical in
glovebox and cloud-infrastructure).

## Classification

- Every job in `.github/workflows/` is listed under `checks` with a
  `classification` and an `owner`. A new, renamed or deleted job without a
  matching entry fails `guardrails / ci-checks`.
- `blocking` is the default. `advisory` and `internal` are downgrades: each
  needs `"class": "policy"` and a `reason`, so it goes through the policy change
  class (sensitive-tier review verdicts). A downgrade without the policy class
  fails validation.
- Every `continue-on-error: true` step is listed under `advisory_steps` as
  `non-blocking` with an owner and reason.

## Bounded rerun

Test steps run through `scripts/ci-checks.py run --name NAME -- CMD`:

- A failed command is rerun exactly once (`rerun.max_reruns: 1`), on the same
  commit, tracked diff and untracked files. If the checkout changed, the check
  fails closed without a rerun.
- Fail then pass is reported as flaky (a warning annotation, the job summary
  and `report.json` with the commit and both attempts) and does not block.
- Fail twice blocks.

Local checks:

```bash
python3 scripts/ci-checks.py --validate
python3 scripts/ci-checks.py --self-test
bash scripts/check-gitleaks.sh --self-test
```
