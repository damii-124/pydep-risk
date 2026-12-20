"""Read requirements.txt, pyproject.toml and pinned lockfiles into normalized records."""
from __future__ import annotations

import re
import tomllib
from dataclasses import dataclass
from pathlib import Path

from packaging.requirements import InvalidRequirement, Requirement
from packaging.utils import canonicalize_name


@dataclass(frozen=True)
class Declared:
    name: str  # canonical
    specifier: str  # as declared, e.g. "==2.25.0" or ">=1,<2" or ""
    source: str  # file it came from
    pinned_version: str | None  # set when specifier is a single ==

    @property
    def raw(self) -> str:
        return f"{self.name}{self.specifier}"


def _to_declared(line: str, source: str) -> Declared | None:
    try:
        r = Requirement(line)
    except InvalidRequirement:
        return None
    if r.marker and not r.marker.evaluate({"extra": ""}):
        return None
    spec = str(r.specifier)
    pins = [s for s in r.specifier if s.operator == "==" and "*" not in s.version]
    pinned = pins[0].version if len(r.specifier) == 1 and pins else None
    return Declared(canonicalize_name(r.name), spec, source, pinned)


def parse_requirements(path: Path) -> list[Declared]:
    out: list[Declared] = []
    for raw in path.read_text().splitlines():
        line = re.sub(r"\s+#.*$", "", raw).strip()
        if not line or line.startswith(("#", "-", "git+", "http")):
            continue  # options, includes and VCS/URL requirements are skipped (documented limitation)
        line = line.split(" --hash")[0].rstrip("\\ ").strip()
        d = _to_declared(line, path.name)
        if d:
            out.append(d)
    return out


def parse_pyproject(path: Path) -> list[Declared]:
    data = tomllib.loads(path.read_text())
    deps = list(data.get("project", {}).get("dependencies", []))
    poetry = data.get("tool", {}).get("poetry", {}).get("dependencies", {})
    for name, spec in poetry.items():
        if name.lower() == "python":
            continue
        if isinstance(spec, str):
            deps.append(f"{name}{_poetry_spec(spec)}")
    return [d for d in (_to_declared(x, path.name) for x in deps) if d]


def _poetry_spec(s: str) -> str:
    s = s.strip()
    if s == "*":
        return ""
    if s.startswith("^"):
        v = s[1:]
        major = v.split(".")[0]
        return f">={v},<{int(major) + 1}" if major != "0" else f">={v}"
    if s.startswith("~"):
        v = s[1:]
        parts = v.split(".")
        return f">={v},<{parts[0]}.{int(parts[1]) + 1}" if len(parts) > 1 else f">={v}"
    return s if s[0] in "<>=!" else f"=={s}"


def read_manifest(project: Path) -> list[Declared]:
    """Prefer a pinned lock-style requirements file, then requirements.txt, then pyproject.toml."""
    for name in ("requirements.lock", "requirements.txt"):
        p = project / name
        if p.exists():
            return parse_requirements(p)
    p = project / "pyproject.toml"
    if p.exists():
        return parse_pyproject(p)
    raise FileNotFoundError(f"no requirements.lock, requirements.txt or pyproject.toml in {project}")
