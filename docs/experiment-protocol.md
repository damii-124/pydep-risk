# Experiment protocol

1. `pip install -e ".[dev]"`, record `pip freeze` and `pip-audit --version`.
2. `pytest -q` must pass.
3. `python benchmark/run_benchmark.py` writes `results/benchmark.{json,md}` and refreshes snapshots. Commit both with the date.
4. For repeat runs without network, use `--snapshot-in`.
5. Any change to weights, cases or matching logic after seeing results is recorded as a deviation in `results/DEVIATIONS.md`.

Committed run: Python 3.11.9, pip-audit 2.10.1, advisory data collected 2026-12-20.
