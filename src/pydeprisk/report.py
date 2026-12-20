from __future__ import annotations

import json
from pathlib import Path

from .remediate import Step
from .risk import Finding, rank_context, rank_severity_only
from .validate import Validation


def to_json(findings: list[Finding], steps: list[Step], snapshot_meta: dict, validation: Validation | None) -> dict:
    return {
        "advisory_source": snapshot_meta,
        "findings": [f.to_json() for f in rank_context(findings)],
        "severity_only_order": [f"{f.package}:{f.advisory_id}" for f in rank_severity_only(findings)],
        "plan": [s.to_json() for s in steps],
        "validation": validation.to_json() if validation else None,
    }


def to_markdown(rep: dict) -> str:
    L = ["# Dependency risk report", "", f"Advisory source: {rep['advisory_source'].get('source')} collected {rep['advisory_source'].get('collected_at')}", ""]
    L.append(f"{len(rep['findings'])} findings, ranked by context-aware score (components shown).")
    L += ["", "| # | package | advisory | score | severity | direct | exposure | fix |", "|---|---|---|---|---|---|---|---|"]
    for i, f in enumerate(rep["findings"], 1):
        L.append(f"| {i} | {f['package']}=={f['version']} | {f['advisory_id']} | {f['score']} | {f['severity']} | {'yes' if f['direct'] else 'no'} | {f['exposure']} | {', '.join(f['fixed_versions'][:2]) or 'none'} |")
    L += ["", "## Why each score", ""]
    for f in rep["findings"]:
        L.append(f"- **{f['package']} {f['advisory_id']}** ({f['score']}): " + "; ".join(f["rationale"]))
    L += ["", "## Remediation plan (proposed only)", ""]
    for s in rep["plan"]:
        tgt = f" -> {s['target']}" if s["target"] else ""
        L.append(f"- `{s['package']} {s['current']}{tgt}`: {s['action']}. {s['reason']}" + (f" Blockers: {'; '.join(s['blockers'])}." if s["blockers"] else ""))
    v = rep.get("validation")
    if v:
        L += ["", "## Validation (isolated venv)", "", f"baseline tests: {v['baseline_tests']}; candidate tests: {v['candidate_tests']}; pip check: {v['pip_check']}; {v['seconds']:.0f}s", ""]
        for o in v["outcomes"]:
            L.append(f"- {o['package']}: **{o['status']}**. {o['detail']}")
    return "\n".join(L) + "\n"


def write(rep: dict, out: Path) -> None:
    out.mkdir(parents=True, exist_ok=True)
    (out / "report.json").write_text(json.dumps(rep, indent=1, sort_keys=True))
    (out / "report.md").write_text(to_markdown(rep))
