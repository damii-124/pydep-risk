# Methodology

- RQ1 detection: run pydeprisk (OSV) and pip-audit (PyPI advisory data) on the same resolved package set. Findings are matched when their id/alias sets overlap. Disagreements are listed, not adjudicated automatically.
- RQ2 prioritisation: compare the context-aware order and the severity-only order with an expert-labelled priority CSV (`pydeprisk eval-ranking`). Labels must be written before looking at either ranking and not by the person tuning weights. Weights may only be tuned on a development split. **No labels exist yet; no result is claimed.**
- RQ3 remediation: for each plan, install the candidate set in a clean venv, run `pip check` and the case's test command, rescan, and report fixed / unresolved / blocked / not_verifiable / regression.
- Repeatability: replay the recorded advisory snapshot and compare findings.

Run the benchmark with `python benchmark/run_benchmark.py` (network required). Advisory feeds change over time, so counts differ between runs on different days; the committed snapshots pin one collection (`benchmark/snapshots`).
