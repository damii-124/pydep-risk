"""Validation runner: apply a plan in a disposable venv, run tests and pip check, rescan."""
from __future__ import annotations

import shutil
import subprocess
import tempfile
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path

from .graph import Graph, resolve_in_venv
from .manifest import Declared
from .remediate import Step, plan
from .risk import build_findings


@dataclass
class Outcome:
    package: str
    status: str  # fixed | unresolved | blocked | not_verifiable | regression
    detail: str = ""
    remaining_advisories: list[str] = field(default_factory=list)

    def to_json(self) -> dict:
        return asdict(self)


@dataclass
class Validation:
    baseline_tests: str  # passed | failed | not_run
    candidate_tests: str
    pip_check: str
    seconds: float
    resolver_error: str
    outcomes: list[Outcome]
    rounds: int = 0

    def to_json(self) -> dict:
        d = asdict(self)
        return d


def _run_tests(cmd: str | None, cwd: Path, venv: Path) -> str:
    if not cmd:
        return "not_run"
    env_path = f"{venv / 'bin'}:/usr/bin:/bin"
    r = subprocess.run(cmd, shell=True, cwd=cwd, capture_output=True, text=True, env={"PATH": env_path, "HOME": str(cwd), "VIRTUAL_ENV": str(venv)})
    return "passed" if r.returncode == 0 else "failed"


def candidate_requirements(declared: list[Declared], overrides: dict[str, str]) -> list[str]:
    """Original constraints with fixed targets substituted. Transitive fixes are appended as pins."""
    lines, seen = [], set()
    for d in declared:
        seen.add(d.name)
        lines.append(f"{d.name}=={overrides[d.name]}" if d.name in overrides else f"{d.name}{d.specifier}")
    lines += [f"{pkg}=={tgt}" for pkg, tgt in overrides.items() if pkg not in seen]
    return lines


MAX_ROUNDS = 3


def validate(project: Path, declared: list[Declared], graph: Graph, steps: list[Step], source, test_cmd: str | None) -> Validation:
    """Apply the plan in disposable venvs, re-planning each round because fixing a parent can unblock a child."""
    t0 = time.perf_counter()
    work = Path(tempfile.mkdtemp(prefix="pydeprisk-val-"))
    try:
        original_ids = {s.package: set(s.advisories) for s in steps}
        base_req = work / "baseline.txt"
        base_req.write_text("\n".join(f"{d.name}{d.specifier}" for d in declared))
        try:
            _, base_venv = resolve_in_venv(base_req, declared, work / "base")
            baseline = _run_tests(test_cmd, project, base_venv)
        except subprocess.CalledProcessError:
            baseline = "not_run"
        overrides: dict[str, str] = {}
        cur_steps, cur_graph, venv, resolver_err = steps, graph, None, ""
        rounds = 0
        for rnd in range(MAX_ROUNDS):
            actionable = [s for s in cur_steps if s.action in ("update_direct", "pin_transitive") and overrides.get(s.package) != s.target]
            if not actionable:
                break
            trial = {**overrides, **{s.package: s.target for s in actionable}}
            req = work / f"candidate{rnd}.txt"
            req.write_text("\n".join(candidate_requirements(declared, trial)))
            try:
                new_graph, new_venv = resolve_in_venv(req, declared, work / f"cand{rnd}")
            except subprocess.CalledProcessError as e:
                resolver_err = (e.stderr.decode() if isinstance(e.stderr, bytes) else str(e.stderr))[-400:]
                break
            overrides, cur_graph, venv, rounds = trial, new_graph, new_venv, rnd + 1
            declared_now = [Declared(d.name, f"=={overrides[d.name]}" if d.name in overrides else d.specifier, d.source, overrides.get(d.name, d.pinned_version)) for d in declared]
            declared_now += [Declared(p, f"=={v}", "plan", v) for p, v in overrides.items() if p not in {d.name for d in declared}]
            cur_steps = plan(cur_graph, declared_now, build_findings(cur_graph, source))
        if venv is None:
            outs = [Outcome(s.package, "blocked", "resolver rejected the candidate set" if s.action in ("update_direct", "pin_transitive") else s.reason) for s in steps]
            return Validation(baseline, "not_run", "not_run", time.perf_counter() - t0, resolver_err, outs, 0)
        pc = subprocess.run([str(venv / "bin" / "python"), "-m", "pip", "check"], capture_output=True, text=True)
        pip_check = "passed" if pc.returncode == 0 else "failed: " + pc.stdout.strip()[:200]
        cand_tests = _run_tests(test_cmd, project, venv)
        remaining: dict[str, list[str]] = {}
        for f in build_findings(cur_graph, source):
            remaining.setdefault(f.package, []).append(f.advisory_id)
        blocked_now = {s.package: s for s in cur_steps if s.action == "blocked_by_dependent"}
        outs = []
        for pkg, ids in sorted(original_ids.items()):
            left = [a for a in remaining.get(pkg, []) if a in ids]
            if left and pkg in blocked_now:
                outs.append(Outcome(pkg, "blocked", "; ".join(blocked_now[pkg].blockers), left))
            elif left:
                outs.append(Outcome(pkg, "unresolved", "advisories remain after the update", left))
            elif test_cmd is None:
                outs.append(Outcome(pkg, "not_verifiable", "advisories gone; no test command supplied"))
            elif baseline != "passed":
                outs.append(Outcome(pkg, "not_verifiable", f"advisories gone; baseline tests {baseline}"))
            elif cand_tests == "failed":
                outs.append(Outcome(pkg, "regression", "advisories gone but tests fail after the update"))
            else:
                outs.append(Outcome(pkg, "fixed", "advisories gone, tests pass"))
        return Validation(baseline, cand_tests, pip_check, time.perf_counter() - t0, "", outs, rounds)
    finally:
        shutil.rmtree(work, ignore_errors=True)
