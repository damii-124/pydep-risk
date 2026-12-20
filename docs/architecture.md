# Architecture

| Module | File | Output |
|---|---|---|
| Manifest reader | `manifest.py` | normalized `Declared` records, constraints preserved |
| Resolver | `graph.py` | graph of installed packages, direct set, paths to any package |
| Advisory collector | `advisories.py` | OSV records, saved as `Snapshot` (source, date, records) |
| Normalizer | `risk.dedupe_records` | one finding per issue, GHSA/PYSEC/CVE aliases merged |
| Risk engine | `risk.py` | score with every component and a rationale list |
| Planner | `remediate.py` | proposed steps: update_direct, pin_transitive, blocked_by_dependent, no_fix_available |
| Validator | `validate.py` | disposable venvs, tests, `pip check`, rescan, up to 3 re-plan rounds |
| Reporter | `report.py` | `report.json` and `report.md` |

The user's environment is never modified. Resolution and validation run in temporary venvs that are deleted afterwards.
