from pathlib import Path

from packaging.version import Version

from pydeprisk.advisories import OfflineSource, Snapshot, affects, cvss3_base, fixed_versions, severity_of
from pydeprisk.graph import Graph, Node
from pydeprisk.manifest import parse_pyproject, parse_requirements
from pydeprisk.ranking import kendall_tau, top_k_overlap
from pydeprisk.remediate import choose_target, plan
from pydeprisk.risk import build_findings, dedupe_records, rank_context, rank_severity_only


def rec(id_, pkg, intro, fixed, aliases=(), sev=None, text=None):
    r = {"id": id_, "aliases": list(aliases), "summary": id_, "affected": [{"package": {"name": pkg, "ecosystem": "PyPI"}, "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": intro}, {"fixed": fixed}]}]}]}
    if sev:
        r["severity"] = [{"type": "CVSS_V3", "score": sev}]
    if text:
        r["database_specific"] = {"severity": text}
    return r


GRAPH = Graph(
    {
        "app-lib": Node("app-lib", "1.0", [{"name": "deep", "specifier": ">=1,<2"}, {"name": "lonely", "specifier": ""}], ["app_lib"]),
        "deep": Node("deep", "1.5", [], ["deep"]),
        "lonely": Node("lonely", "3.0", [], ["lonely"]),
    },
    ["app-lib", "lonely"],
)
SNAP = Snapshot("test", "2026-01-01", {
    "app-lib==1.0": [],
    "deep==1.5": [rec("GHSA-aaaa", "deep", "0", "1.9", ["CVE-1"], text="HIGH"), rec("PYSEC-1", "deep", "0", "1.9", ["CVE-1", "GHSA-aaaa"])],
    "lonely==3.0": [rec("GHSA-bbbb", "lonely", "0", "3.1", sev="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")],
})


def test_requirements_and_pyproject(tmp_path: Path):
    (tmp_path / "requirements.txt").write_text("# c\nrequests==2.25.1  # pin\nflask>=2,<3\n-r other.txt\ngit+https://x/y.git\n")
    d = {x.name: x for x in parse_requirements(tmp_path / "requirements.txt")}
    assert d["requests"].pinned_version == "2.25.1" and d["flask"].pinned_version is None and len(d) == 2
    (tmp_path / "pyproject.toml").write_text('[project]\nname="x"\ndependencies=["httpx>=0.27", "PyYAML==6.0"]\n')
    assert {x.name for x in parse_pyproject(tmp_path / "pyproject.toml")} == {"httpx", "pyyaml"}


def test_affected_range_matching():
    r = rec("X", "deep", "1.2", "1.9")
    assert affects(r, "deep", "1.5") and not affects(r, "deep", "1.1") and not affects(r, "deep", "1.9")
    assert fixed_versions(r, "deep", "1.5") == ["1.9"]


def test_cvss3_known_vectors():
    assert cvss3_base("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H") == 9.8
    assert cvss3_base("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H") == 10.0
    assert severity_of({"database_specific": {"severity": "LOW"}})[0] == 3.0
    assert severity_of({})[0] is None


def test_dedupe_merges_aliases():
    out = dedupe_records(SNAP.entries["deep==1.5"])
    assert len(out) == 1 and out[0]["id"] == "GHSA-aaaa"


def test_paths_and_findings():
    assert GRAPH.paths_to("deep") == [["app-lib", "deep"]]
    fs = build_findings(GRAPH, OfflineSource(SNAP), imports={"lonely"})
    by = {f.package: f for f in fs}
    assert not by["deep"].direct and by["lonely"].direct
    assert by["lonely"].exposure == "imported_by_app" and by["deep"].exposure == "unknown"
    assert all(f.range_check == "agrees" for f in fs)
    # every score component is retained and sums to the score (before the cap)
    assert abs(sum(by["deep"].components.values()) - by["deep"].score) < 1e-9


def test_context_ranking_can_differ_from_severity():
    fs = build_findings(GRAPH, OfflineSource(SNAP), imports={"lonely"})
    assert rank_severity_only(fs)[0].package == "lonely"  # 9.8 vs mapped HIGH 7.5
    assert rank_context(fs)[0].package == "lonely"


def test_unknown_exposure_is_not_scored():
    fs = build_findings(GRAPH, OfflineSource(SNAP), imports=None)
    assert all("imported_by_app" not in f.components for f in fs)


def test_plan_blocked_and_target_choice():
    fs = build_findings(GRAPH, OfflineSource(SNAP), imports=None)
    from pydeprisk.manifest import Declared

    declared = [Declared("app-lib", "==1.0", "t", "1.0"), Declared("lonely", "==3.0", "t", "3.0")]
    steps = {s.package: s for s in plan(GRAPH, declared, fs)}
    assert steps["lonely"].action == "update_direct" and steps["lonely"].target == "3.1"
    assert steps["deep"].action == "pin_transitive" and steps["deep"].target == "1.9"  # fix fits app-lib's deep<2
    snap2 = Snapshot("t", "d", {**SNAP.entries, "deep==1.5": [rec("GHSA-c", "deep", "0", "2.1")]})
    blocked = {s.package: s for s in plan(GRAPH, declared, build_findings(GRAPH, OfflineSource(snap2)))}
    assert blocked["deep"].action == "blocked_by_dependent" and "app-lib requires deep" in blocked["deep"].blockers[0]


def test_choose_target_prefers_same_major():
    class F:
        def __init__(self, fixed):
            self.fixed_versions = fixed

    assert choose_target(Version("1.26.4"), [F(["1.26.17", "2.0.6"]), F(["1.26.5", "2.6.0"])]) == Version("1.26.17")
    assert choose_target(Version("1.26.4"), [F(["2.6.0"])]) == Version("2.6.0")


def test_ranking_metrics():
    labels = {("a", "1"): 1, ("b", "2"): 2, ("c", "3"): 3}
    assert top_k_overlap([("a", "1"), ("c", "3"), ("b", "2")], labels, 1) == 1.0
    assert kendall_tau([("a", "1"), ("b", "2"), ("c", "3")], labels) == 1.0
    assert kendall_tau([("c", "3"), ("b", "2"), ("a", "1")], labels) == -1.0
