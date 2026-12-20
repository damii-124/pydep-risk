# pydeprisk

Context-aware vulnerability assessment and safe remediation planning for Python dependencies.

**Research question:** can adding dependency-path and application context to a vulnerability scan improve prioritisation and reduce unsafe updates compared with severity-only ordering and plain scan-and-bump workflows?

Research prototype. Package presence, affected version ranges, reachability and exploitability are different things; this tool reports the first two and some evidence about the third, and marks the rest unknown.

## Pipeline

manifest reader (`requirements.txt`, `requirements.lock`, `pyproject.toml`) → resolver (clean venv, dependency graph with paths) → advisory collector (OSV, recorded as a replayable snapshot) → normalizer (merges GHSA/PYSEC/CVE aliases, local affected-range check) → risk engine (transparent score, every component kept) → remediation planner (proposes only) → validation runner (disposable venv, tests, `pip check`, rescan, re-plan up to 3 rounds) → JSON and Markdown report.

## Quick start

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
pytest -q                                                    # offline unit tests
pydeprisk scan benchmark/cases/c02_transitive_requests \
  --src benchmark/cases/c02_transitive_requests/app.py \
  --test-cmd "python tests/smoke.py" --validate --out out/    # needs network
pydeprisk scan <project> --snapshot-in benchmark/snapshots/c02_transitive_requests.json --graph graph.json   # offline replay
```

Options worth knowing: `--kev <file>` adds exploited-CVE evidence, `--no-context` disables the import scan, `eval-ranking report.json labels.csv` scores orderings against expert labels.

## Risk score (initial heuristic, not tuned)

severity (CVSS v3 computed from the vector, or the source's text severity mapped, else 5.0 flagged unknown) + 1.0 direct + 0.25 per extra path (cap 0.5) + 1.5 if the app imports the package + 0.5 if it imports a parent + 2.0 if listed in supplied KEV data, capped at 10. Unknown evidence adds nothing. Weights are untuned defaults; `docs/methodology.md` describes how they must be tuned and evaluated before any claim.

## Benchmark (measured, one run)

5 small cases: direct pin, transitive resolution, a Flask stack, a fully pinned lock, and a clean control. Full table in `results/benchmark.md`.

- Detection: after merging aliases, pydeprisk (OSV) and pip-audit (PyPI advisory data) agreed on 46 of the findings reported across the cases. pydeprisk reported one more (CVE-2024-39689 on certifi 2020.12.5) that pip-audit did not. The clean control produced 0 findings in both. Neither tool is ground truth.
- Remediation: on the 3 cases with a smoke test (c01, c02, c04), the planned updates removed the targeted advisories and the smoke test still passed. The first-round plan marked idna and urllib3 as blocked by requests; after requests was updated, the next round unblocked them, which is why validation re-plans.
- Repeatability: replaying the recorded advisory snapshot gave identical findings in all 5 cases.

Not done: the prioritisation study (RQ2). It needs an independent expert-labelled priority set, which does not exist yet, so no ranking-quality claim is made. `eval-ranking` is ready for that file.

## Limitations

See `docs/limitations.md`. Short version: tiny benchmark, weak (smoke-test) functional oracle, OSV-only collection, `requirements`/`pyproject` only (no poetry.lock/uv.lock parsing), unknown-by-default exposure, untuned weights, no literature review yet.
