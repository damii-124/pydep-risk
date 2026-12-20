"""Remediation planner. Proposes changes only; never touches the user's environment."""
from __future__ import annotations

from collections import defaultdict
from dataclasses import asdict, dataclass, field

from packaging.specifiers import InvalidSpecifier, SpecifierSet
from packaging.version import Version

from .graph import Graph
from .manifest import Declared
from .risk import Finding


@dataclass
class Step:
    package: str
    current: str
    target: str | None
    action: str  # update_direct | pin_transitive | blocked_by_dependent | no_fix_available
    advisories: list[str]
    reason: str
    blockers: list[str] = field(default_factory=list)
    needs_manifest_edit: bool = False

    def to_json(self) -> dict:
        return asdict(self)


def choose_target(cur: Version, fs: list[Finding]) -> Version:
    """Smallest version fixing every advisory, preferring the current major line.

    Advisories often list one fixed version per release branch (for example 1.26.17 and 2.0.6).
    Staying on the current major avoids a breaking jump when every advisory has such a fix.
    """
    same = []
    for f in fs:
        opts = [Version(v) for v in f.fixed_versions if Version(v).major == cur.major]
        if not opts:
            same = None
            break
        same.append(min(opts))
    if same:
        return max(same)
    return max(min(Version(v) for v in f.fixed_versions) for f in fs)


def plan(graph: Graph, declared: list[Declared], findings: list[Finding]) -> list[Step]:
    by_pkg: dict[str, list[Finding]] = defaultdict(list)
    for f in findings:
        by_pkg[f.package].append(f)
    decl = {d.name: d for d in declared}
    steps: list[Step] = []
    for pkg, fs in sorted(by_pkg.items()):
        cur = graph.nodes[pkg].version
        ids = sorted({f.advisory_id for f in fs})
        if any(not f.fixed_versions for f in fs):
            steps.append(Step(pkg, cur, None, "no_fix_available", ids, "at least one advisory lists no fixed version above the current one"))
            continue
        target = choose_target(Version(cur), fs)
        target_s = str(target)
        blockers = []
        for parent, spec in graph.dependents(pkg):
            try:
                if spec and target not in SpecifierSet(spec):
                    blockers.append(f"{parent} requires {pkg}{spec}")
            except InvalidSpecifier:
                continue
        d = decl.get(pkg)
        if d and d.specifier and d.pinned_version is None:
            try:
                if target not in SpecifierSet(d.specifier):
                    blockers.append(f"manifest declares {pkg}{d.specifier}")
            except InvalidSpecifier:
                pass
        if blockers:
            steps.append(Step(pkg, cur, target_s, "blocked_by_dependent", ids, "the minimal fixed version violates a declared constraint", blockers))
        elif d:
            steps.append(Step(pkg, cur, target_s, "update_direct", ids, "minimal fixed version satisfies all known constraints", needs_manifest_edit=d.pinned_version is not None))
        else:
            steps.append(Step(pkg, cur, target_s, "pin_transitive", ids, "add a constraint/pin so the resolver picks the fixed version", needs_manifest_edit=True))
    return steps
