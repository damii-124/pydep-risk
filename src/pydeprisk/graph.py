"""Dependency graph: resolve in an isolated venv, snapshot it, compute paths from direct deps."""
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

from packaging.requirements import Requirement
from packaging.utils import canonicalize_name

from .manifest import Declared

# runs inside the target venv; prints installed distributions as JSON
_DUMP = r"""
import json, importlib.metadata as m
from packaging.requirements import Requirement
out = {}
for d in m.distributions():
    name = d.metadata["Name"]
    if not name: continue
    reqs = []
    for r in (d.requires or []):
        try: q = Requirement(r)
        except Exception: continue
        if q.marker and not q.marker.evaluate({"extra": ""}): continue
        reqs.append({"name": q.name, "specifier": str(q.specifier)})
    tl = d.read_text("top_level.txt") or ""
    out[name.lower().replace("_","-")] = {"name": name, "version": d.version, "requires": reqs,
        "import_names": [x for x in tl.split() if x]}
print(json.dumps(out))
"""


@dataclass
class Node:
    name: str
    version: str
    requires: list[dict]  # [{name, specifier}]
    import_names: list[str] = field(default_factory=list)


@dataclass
class Graph:
    nodes: dict[str, Node]  # canonical name -> Node
    direct: list[str]  # canonical names of manifest dependencies

    def dependents(self, name: str) -> list[tuple[str, str]]:
        """(parent, specifier) pairs for every installed package that requires `name`."""
        out = []
        for n in self.nodes.values():
            for r in n.requires:
                if canonicalize_name(r["name"]) == name:
                    out.append((canonicalize_name(n.name), r["specifier"]))
        return out

    def paths_to(self, target: str, max_paths: int = 20) -> list[list[str]]:
        """All simple paths direct-dependency -> target (bounded)."""
        paths: list[list[str]] = []

        def walk(cur: str, trail: list[str]):
            if len(paths) >= max_paths:
                return
            if cur == target:
                paths.append(trail)
                return
            node = self.nodes.get(cur)
            if not node:
                return
            for r in node.requires:
                nxt = canonicalize_name(r["name"])
                if nxt not in trail:
                    walk(nxt, trail + [nxt])

        for d in self.direct:
            walk(d, [d])
        return paths

    def to_json(self) -> dict:
        return {
            "direct": self.direct,
            "nodes": {k: {"name": v.name, "version": v.version, "requires": v.requires, "import_names": v.import_names} for k, v in self.nodes.items()},
        }

    @classmethod
    def from_json(cls, d: dict) -> "Graph":
        return cls({k: Node(v["name"], v["version"], v["requires"], v.get("import_names", [])) for k, v in d["nodes"].items()}, d["direct"])


def resolve_in_venv(requirements: Path, direct: list[Declared], work: Path | None = None, extra_args: list[str] | None = None) -> tuple[Graph, Path]:
    """Create a clean venv, install the requirements, dump the installed graph. Returns (graph, venv_dir)."""
    work = work or Path(tempfile.mkdtemp(prefix="pydeprisk-"))
    venv = work / "venv"
    subprocess.run([sys.executable, "-m", "venv", str(venv)], check=True)
    py = venv / "bin" / "python"
    subprocess.run([str(py), "-m", "pip", "install", "-q", "packaging", *(extra_args or []), "-r", str(requirements)], check=True, capture_output=True)
    raw = subprocess.run([str(py), "-c", _DUMP], check=True, capture_output=True, text=True).stdout
    data = json.loads(raw)
    nodes = {canonicalize_name(k): Node(v["name"], v["version"], v["requires"], v["import_names"]) for k, v in data.items() if canonicalize_name(k) not in {"pip", "setuptools", "wheel", "packaging"} or canonicalize_name(k) in {d.name for d in direct}}
    return Graph(nodes, [d.name for d in direct if d.name in nodes]), venv
