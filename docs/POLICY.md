# Policy file (`.shorline.yml`)

Shorline loads `.shorline.yml` from the first scanned path, or from the current directory if it is not there. You can also pass `--policy FILE`. Any field you leave out uses its default. For compatibility with the project's former name, a legacy `.pqcmap.yml` is read when no `.shorline.yml` is found.

```yaml
risk:
  crqc_year: 2035            # Mosca Z: assumed year a CRQC exists (planning assumption)
  shelf_life_years: 10       # Mosca X: default confidentiality lifetime of data
  migration_years: 5         # Mosca Y: how long your migration will take
  shelf_life_by_path:        # longer-lived data raises key-exchange risk
    "services/payments/**": 25
    "services/health-records/**": 30

fail_on:
  severity: high             # critical | high | medium | low | none
  new_only: true             # with a baseline, only findings not in it fail
  ignore_tests: true         # test-code findings are reported but never fail
  statuses: [quantum-vulnerable, classically-broken]

deny_algorithms: [MD5, DES, RC4, 3DES]   # always fail, regardless of score

exclude_paths: ["third_party/**", "docs/**"]
include_tests: true

baseline: .shorline-baseline.json

exceptions:                  # risk acceptances that are tracked and expire
  - fingerprint: 7d0d5757bbcf462f2258886a
    reason: "Legacy partner integration; migration ticket SEC-1234"
    expires: 2027-06-30
```

## Adopting it on an existing codebase

1. `shorline baseline .` records today's findings as accepted in `.shorline-baseline.json`. Commit that file.
2. In CI, run `shorline scan . --fail --baseline .shorline-baseline.json`, or use the GitHub Action with `baseline:`. From then on, only **new** quantum-vulnerable crypto fails a pull request.
3. Work through the baseline using the CBOM and report, and regenerate the baseline as items are fixed.

Fingerprints hash the rule, file, algorithm and normalized code line. Because the line number is not part of the hash, moving code around does not reset the baseline.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Scan finished and the policy passed (or `--fail` was not set) |
| 1 | Policy violations (`--fail`) |
| 2 | Usage, I/O or policy-file error |
