# gitleaks self-test fixtures (O3, G2/G3)

`scripts/check-gitleaks.sh --self-test` scans each fixture with `.gitleaks.toml`,
both as a commit range (`gitleaks git`) and as a tree (`gitleaks dir`).

- `fail/*.tmpl` must be rejected by the rule named on their `gitleaks-expect:`
  line. Placeholders are filled with fresh random values at test time, so no
  real-looking secret or ID is ever committed: `{{HEX32}}` (32 hex chars),
  `{{UUID}}` (a random v4 UUID) and `{{ALNUM36}}` (36 alphanumerics).
- `pass/*` are the corrections and must produce no findings.
