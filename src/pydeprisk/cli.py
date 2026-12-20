from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .advisories import OfflineSource, OSVSource, Snapshot
from .context import app_imports, load_kev
from .graph import Graph, resolve_in_venv
from .manifest import read_manifest
from .ranking import kendall_tau, load_labels, top_k_overlap
from .remediate import plan
from .report import to_json, to_markdown, write
from .risk import build_findings, rank_context, rank_severity_only
from .validate import validate


def _manifest_file(project: Path) -> Path:
    for n in ("requirements.lock", "requirements.txt"):
        if (project / n).exists():
            return project / n
    raise SystemExit("resolving needs requirements.lock or requirements.txt (pyproject-only projects: pass --graph)")


def scan(a) -> int:
    project = Path(a.project).resolve()
    declared = read_manifest(project)
    if a.graph:
        graph = Graph.from_json(json.loads(Path(a.graph).read_text()))
    else:
        graph, _ = resolve_in_venv(_manifest_file(project), declared)
    if a.save_graph:
        Path(a.save_graph).write_text(json.dumps(graph.to_json(), indent=1, sort_keys=True))
    if a.snapshot_in:
        snap = Snapshot.load(Path(a.snapshot_in))
        source = OfflineSource(snap)
    else:
        source = OSVSource()
        snap = source.snapshot
    imports = app_imports([Path(p) for p in a.src] if a.src else [project]) if not a.no_context else None
    kev = load_kev(Path(a.kev)) if a.kev else None
    findings = build_findings(graph, source, imports, kev)
    if a.snapshot_out and not a.snapshot_in:
        snap.save(Path(a.snapshot_out))
    steps = plan(graph, declared, findings)
    val = validate(project, declared, graph, steps, source, a.test_cmd) if a.validate else None
    rep = to_json(findings, steps, {"source": snap.source, "collected_at": snap.collected_at}, val)
    write(rep, Path(a.out))
    print(to_markdown(rep))
    return 1 if findings else 0


def eval_ranking(a) -> int:
    rep = json.loads(Path(a.report).read_text())
    labels = load_labels(Path(a.labels))
    ctx = [(f["package"], f["advisory_id"]) for f in rep["findings"]]
    sev = [tuple(x.split(":", 1)) for x in rep["severity_only_order"]]
    for name, order in (("context-aware", ctx), ("severity-only", sev)):
        print(f"{name}: top-{a.k} overlap={top_k_overlap(order, labels, a.k):.2f} kendall_tau={kendall_tau(order, labels)}")
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="pydeprisk")
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("scan", help="assess a project's dependencies")
    s.add_argument("project")
    s.add_argument("--graph", help="reuse a saved graph JSON instead of resolving in a venv")
    s.add_argument("--save-graph")
    s.add_argument("--snapshot-in", help="replay advisories from a snapshot (offline, repeatable)")
    s.add_argument("--snapshot-out", help="record advisories fetched from OSV")
    s.add_argument("--src", nargs="*", help="source dirs scanned for imports (default: project dir)")
    s.add_argument("--no-context", action="store_true")
    s.add_argument("--kev", help="JSON list of exploited CVE ids (or the CISA KEV catalog)")
    s.add_argument("--validate", action="store_true", help="apply the plan in a disposable venv and rescan")
    s.add_argument("--test-cmd", help="command run inside each venv, e.g. 'python tests/smoke.py'")
    s.add_argument("--out", default="pydeprisk-out")
    s.set_defaults(fn=scan)
    e = sub.add_parser("eval-ranking", help="compare orderings with expert labels CSV")
    e.add_argument("report")
    e.add_argument("labels")
    e.add_argument("-k", type=int, default=5)
    e.set_defaults(fn=eval_ranking)
    a = ap.parse_args(argv)
    return a.fn(a)


if __name__ == "__main__":
    sys.exit(main())
