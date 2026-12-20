"""Transparent rule-based risk model. Every component of the score is kept and reported.

Weights are initial defaults chosen for readability, NOT tuned or validated.
Unknown evidence adds nothing: absence of an import is not proof of unreachability.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass, field

from packaging.utils import canonicalize_name

from .advisories import affects, fixed_versions, severity_of
from .graph import Graph

WEIGHTS = {"direct": 1.0, "extra_path": 0.25, "extra_path_cap": 0.5, "imported_by_app": 1.5, "imported_via_dependency": 0.5, "exploit_known": 2.0}
UNKNOWN_SEVERITY = 5.0


@dataclass
class Finding:
    package: str
    version: str
    advisory_id: str
    aliases: list[str]
    summary: str
    source: str
    severity: float | None
    severity_source: str
    direct: bool
    paths: list[list[str]]
    exposure: str  # imported_by_app | imported_via_dependency | unknown
    exploit_known: bool | None  # None = no exploit data supplied
    fixed_versions: list[str]
    range_check: str  # agrees | disagrees (local matcher vs source)
    components: dict[str, float] = field(default_factory=dict)
    score: float = 0.0
    rationale: list[str] = field(default_factory=list)

    def to_json(self) -> dict:
        return asdict(self)


def build_findings(graph: Graph, source, imports: set[str] | None = None, kev: set[str] | None = None) -> list[Finding]:
    findings: list[Finding] = []
    for name, node in sorted(graph.nodes.items()):
        for rec in dedupe_records(source.records(name, node.version)):
            sev, sev_src = severity_of(rec)
            ids = [rec["id"], *rec.get("aliases", [])]
            paths = graph.paths_to(name)
            exposure = _exposure(graph, name, paths, imports)
            exploit = None if kev is None else any(i in kev for i in ids)
            f = Finding(
                package=name, version=node.version, advisory_id=rec["id"], aliases=rec.get("aliases", []),
                summary=rec.get("summary", "")[:160], source="osv.dev", severity=sev, severity_source=sev_src,
                direct=name in graph.direct, paths=paths, exposure=exposure, exploit_known=exploit,
                fixed_versions=fixed_versions(rec, name, node.version),
                range_check="agrees" if affects(rec, name, node.version) else "disagrees",
            )
            score_finding(f)
            findings.append(f)
    return findings


def dedupe_records(records: list[dict]) -> list[dict]:
    """Merge records describing the same issue (GHSA/PYSEC/CVE ids that alias each other)."""
    groups: list[tuple[set[str], list[dict]]] = []
    for r in records:
        ids = {r["id"], *r.get("aliases", [])}
        for g_ids, g in groups:
            if g_ids & ids:
                g_ids |= ids
                g.append(r)
                break
        else:
            groups.append((set(ids), [r]))
    # a later record may bridge two earlier groups
    merged: list[tuple[set[str], list[dict]]] = []
    for g_ids, g in groups:
        for m_ids, m in merged:
            if m_ids & g_ids:
                m_ids |= g_ids
                m.extend(g)
                break
        else:
            merged.append((g_ids, g))
    out = []
    for ids, recs in merged:
        order = {"GHSA": 0, "CVE": 1, "PYSEC": 2}
        recs = sorted(recs, key=lambda r: (order.get(r["id"].split("-")[0], 3), r["id"]))
        head = dict(recs[0])
        head["aliases"] = sorted(ids - {head["id"]})
        if not head.get("severity") and not (head.get("database_specific") or {}).get("severity"):
            for r in recs[1:]:
                if r.get("severity") or (r.get("database_specific") or {}).get("severity"):
                    head["severity"], head["database_specific"] = r.get("severity"), r.get("database_specific")
                    break
        head["affected"] = [a for r in recs for a in r.get("affected", [])]
        out.append(head)
    return out


def _exposure(graph: Graph, name: str, paths: list[list[str]], imports: set[str] | None) -> str:
    if imports is None:
        return "unknown"
    node = graph.nodes[name]
    own = {n.lower().replace("_", "-") for n in node.import_names} | {name}
    imp = {i.lower().replace("_", "-") for i in imports}
    if own & imp:
        return "imported_by_app"
    for p in paths:
        for anc in p[:-1]:
            a = graph.nodes.get(anc)
            if a and ({n.lower().replace("_", "-") for n in a.import_names} | {anc}) & imp:
                return "imported_via_dependency"
    return "unknown"


def score_finding(f: Finding) -> None:
    base = f.severity if f.severity is not None else UNKNOWN_SEVERITY
    comp = {"severity": base}
    why = [f"severity {base} from {f.severity_source}" + (" (unknown, default used)" if f.severity is None else "")]
    if f.direct:
        comp["direct_dependency"] = WEIGHTS["direct"]
        why.append("declared directly in the manifest")
    else:
        why.append("transitive dependency")
    extra = max(len(f.paths) - 1, 0)
    if extra:
        comp["extra_paths"] = min(extra * WEIGHTS["extra_path"], WEIGHTS["extra_path_cap"])
        why.append(f"{len(f.paths)} dependency paths")
    if f.exposure in ("imported_by_app", "imported_via_dependency"):
        comp[f.exposure] = WEIGHTS[f.exposure]
        why.append(f"exposure: {f.exposure}")
    else:
        why.append("exposure unknown (no positive evidence; not scored)")
    if f.exploit_known:
        comp["exploit_known"] = WEIGHTS["exploit_known"]
        why.append("listed as exploited in the supplied KEV data")
    elif f.exploit_known is None:
        why.append("no exploit data supplied")
    why.append("fix available: " + (", ".join(f.fixed_versions) if f.fixed_versions else "none known"))
    f.components = comp
    f.score = round(min(sum(comp.values()), 10.0), 2)
    f.rationale = why


def rank_context(findings: list[Finding]) -> list[Finding]:
    return sorted(findings, key=lambda f: (-f.score, f.package, f.advisory_id))


def rank_severity_only(findings: list[Finding]) -> list[Finding]:
    return sorted(findings, key=lambda f: (-(f.severity if f.severity is not None else UNKNOWN_SEVERITY), f.package, f.advisory_id))
