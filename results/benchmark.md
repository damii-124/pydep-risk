# Benchmark results

Run 2026-12-20T16:17:37+00:00, Python 3.11.9, pip-audit 2.10.1. Advisory data from OSV, recorded in `benchmark/snapshots/`.

## Detection comparison (RQ1)

| case | packages | pydeprisk findings | pip-audit findings | agree | only pydeprisk | only pip-audit | snapshot replay identical |
|---|---|---|---|---|---|---|---|
| c01_direct_urllib3 | 1 | 11 | 11 | 11 | 0 | 0 | True |
| c02_transitive_requests | 5 | 13 | 13 | 13 | 0 | 0 | True |
| c03_flask_stack | 6 | 2 | 2 | 2 | 0 | 0 | True |
| c04_pinned_lock | 5 | 21 | 20 | 20 | 1 | 0 | True |
| c05_clean_control | 1 | 0 | 0 | 0 | 0 | 0 | True |

Agreement means the two tools reported advisories whose id/alias sets overlap. Neither tool is ground truth; disagreements are listed in `benchmark.json`.

## Remediation (RQ3)

| case | package | outcome | detail |
|---|---|---|---|
| c01_direct_urllib3 | urllib3 | fixed | advisories gone, tests pass |
| c02_transitive_requests | idna | fixed | advisories gone, tests pass |
| c02_transitive_requests | requests | fixed | advisories gone, tests pass |
| c02_transitive_requests | urllib3 | fixed | advisories gone, tests pass |
| c03_flask_stack | flask | not_verifiable | advisories gone; no test command supplied |
| c04_pinned_lock | certifi | fixed | advisories gone, tests pass |
| c04_pinned_lock | idna | fixed | advisories gone, tests pass |
| c04_pinned_lock | requests | fixed | advisories gone, tests pass |
| c04_pinned_lock | urllib3 | fixed | advisories gone, tests pass |

Validation uses each case's smoke test (`tests/smoke.py`) as the only functional check, which is a weak oracle; `fixed` means the targeted advisories disappeared on rescan and the smoke test still passed.
