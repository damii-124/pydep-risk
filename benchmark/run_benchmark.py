"""Run the benchmark cases and write results/benchmark.{json,md}. Needs network (OSV, PyPI)."""
from __future__ import annotations

import hashlib
import json
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from pydeprisk.advisories import OfflineSource, OSVSource, Snapshot  # noqa: E402
from pydeprisk.context import app_imports  # noqa: E402
from pydeprisk.graph import resolve_in_venv  # noqa: E402
from pydeprisk.manifest import read_manifest  # noqa: E402
from pydeprisk.remediate import plan  # noqa: E402
from pydeprisk.risk import build_findings  # noqa: E402
from pydeprisk.validate import validate  # noqa: E402

CASES = ROOT / "benchmark" / "cases"
SNAPS = ROOT / "benchmark" / "snapshots"
VENV_BIN = Path(sys.executable).parent


def pip_audit_ids(pins: list[str], work: Path) -> tuple[set[frozenset[str]], str]:
    req = work / "pinned.txt"
    req.write_text("\n".join(pins))
    r = subprocess.run([str(VENV_BIN / "pip-audit"), "-r", str(req), "--no-deps", "--disable-pip", "-f", "json", "--progress-spinner", "off"], capture_output=True, text=True)
    data = json.loads(r.stdout)
    out = set()
    for d in data["dependencies"]:
        for v in d.get("vulns", []):
            out.add(frozenset({v["id"], *v.get("aliases", [])}))
    ver = subprocess.run([str(VENV_BIN / "pip-audit"), "--version"], capture_output=True, text=True).stdout.strip()
    return out, ver


def match(a: set[frozenset[str]], b: set[frozenset[str]]):
    both = {x for x in a if any(x & y for y in b)}
    return both, a - both, {y for y in b if not any(y & x for x in a)}


def digest(findings) -> str:
    return hashlib.sha256(json.dumps(sorted((f.package, f.version, f.advisory_id, f.score) for f in findings)).encode()).hexdigest()[:16]


def main() -> None:
    SNAPS.mkdir(exist_ok=True)
    rows = []
    for case in sorted(p for p in CASES.iterdir() if p.is_dir()):
        t0 = time.perf_counter()
        declared = read_manifest(case)
        mf = next(case / n for n in ("requirements.lock", "requirements.txt") if (case / n).exists())
        graph, _ = resolve_in_venv(mf, declared)
        src = OSVSource()
        imports = app_imports([case / "app.py"]) if (case / "app.py").exists() else None
        findings = build_findings(graph, src, imports)
        src.snapshot.save(SNAPS / f"{case.name}.json")
        # repeatability: replay the recorded snapshot
        again = build_findings(graph, OfflineSource(Snapshot.load(SNAPS / f"{case.name}.json")), imports)
        steps = plan(graph, declared, findings)
        test_cmd = "python tests/smoke.py" if (case / "tests" / "smoke.py").exists() else None
        val = validate(case, declared, graph, steps, src, test_cmd) if findings else None
        pins = [f"{k}=={n.version}" for k, n in sorted(graph.nodes.items())]
        pa, pa_ver = pip_audit_ids(pins, case if False else Path("/tmp"))
        ours = {frozenset({f.advisory_id, *f.aliases}) for f in findings}
        both, only_ours, only_pa = match(ours, pa)
        depth = {}
        for f in findings:
            d = min((len(p) for p in f.paths), default=0)
            depth[d] = depth.get(d, 0) + 1
        rows.append({
            "case": case.name, "packages": len(graph.nodes), "direct": len(graph.direct), "findings": len(findings),
            "findings_direct": sum(1 for f in findings if f.package in graph.direct and f.package in {d.name for d in declared}),
            "findings_by_min_path_length": depth,
            "pip_audit_findings": len(pa), "agree": len(both), "only_pydeprisk": len(only_ours), "only_pip_audit": len(only_pa),
            "only_pydeprisk_ids": sorted(sorted(x)[0] for x in only_ours), "only_pip_audit_ids": sorted(sorted(x)[0] for x in only_pa),
            "range_check_disagreements": sum(1 for f in findings if f.range_check == "disagrees"),
            "replay_identical": digest(findings) == digest(again),
            "plan": [{"package": s.package, "action": s.action, "target": s.target} for s in steps],
            "validation": val.to_json() if val else None,
            "seconds": round(time.perf_counter() - t0, 1),
        })
        print(case.name, "findings", len(findings), "pip-audit", len(pa), "agree", len(both), flush=True)
    meta = {"run_at": datetime.now(timezone.utc).isoformat(timespec="seconds"), "python": sys.version.split()[0], "pip_audit": pa_ver, "advisory_source": "osv.dev /v1/query (snapshots in benchmark/snapshots)"}
    out = ROOT / "results"
    out.mkdir(exist_ok=True)
    (out / "benchmark.json").write_text(json.dumps({"meta": meta, "cases": rows}, indent=1, sort_keys=True))
    L = ["# Benchmark results", "", f"Run {meta['run_at']}, Python {meta['python']}, {meta['pip_audit']}. Advisory data from OSV, recorded in `benchmark/snapshots/`.", "",
         "## Detection comparison (RQ1)", "", "| case | packages | pydeprisk findings | pip-audit findings | agree | only pydeprisk | only pip-audit | snapshot replay identical |", "|---|---|---|---|---|---|---|---|"]
    for r in rows:
        L.append(f"| {r['case']} | {r['packages']} | {r['findings']} | {r['pip_audit_findings']} | {r['agree']} | {r['only_pydeprisk']} | {r['only_pip_audit']} | {r['replay_identical']} |")
    L += ["", "Agreement means the two tools reported advisories whose id/alias sets overlap. Neither tool is ground truth; disagreements are listed in `benchmark.json`.", "",
          "## Remediation (RQ3)", "", "| case | package | outcome | detail |", "|---|---|---|---|"]
    for r in rows:
        if r["validation"]:
            for o in r["validation"]["outcomes"]:
                L.append(f"| {r['case']} | {o['package']} | {o['status']} | {o['detail']} |")
    L += ["", "Validation uses each case's smoke test (`tests/smoke.py`) as the only functional check, which is a weak oracle; `fixed` means the targeted advisories disappeared on rescan and the smoke test still passed.", ""]
    (out / "benchmark.md").write_text("\n".join(L))
    print("\n".join(L))


if __name__ == "__main__":
    main()
