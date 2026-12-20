"""Advisory collection (OSV) with a recordable snapshot, plus local affected-range matching."""
from __future__ import annotations

import json
import time
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from packaging.utils import canonicalize_name
from packaging.version import InvalidVersion, Version

OSV_QUERY = "https://api.osv.dev/v1/query"


def _v(s: str) -> Version | None:
    try:
        return Version(s)
    except InvalidVersion:
        return None


def affects(record: dict, name: str, version: str) -> bool:
    """Evaluate an OSV record's affected entries for a PyPI package at a version."""
    ver = _v(version)
    for aff in record.get("affected", []):
        pkg = aff.get("package", {})
        if pkg.get("ecosystem") != "PyPI" or canonicalize_name(pkg.get("name", "")) != name:
            continue
        if version in aff.get("versions", []):
            return True
        for rng in aff.get("ranges", []):
            if rng.get("type") not in ("ECOSYSTEM", "SEMVER") or ver is None:
                continue
            inside = False
            for ev in rng.get("events", []):
                if "introduced" in ev:
                    intro = ev["introduced"]
                    inside = intro == "0" or (_v(intro) is not None and ver >= _v(intro))
                elif "fixed" in ev and inside and _v(ev["fixed"]) is not None and ver >= _v(ev["fixed"]):
                    inside = False
                elif "last_affected" in ev and inside and _v(ev["last_affected"]) is not None and ver > _v(ev["last_affected"]):
                    inside = False
            if inside:
                return True
    return False


def fixed_versions(record: dict, name: str, version: str) -> list[str]:
    """Fixed versions from the ranges of this record that contain `version`."""
    out = []
    for aff in record.get("affected", []):
        pkg = aff.get("package", {})
        if canonicalize_name(pkg.get("name", "")) != name:
            continue
        for rng in aff.get("ranges", []):
            fixed = [ev["fixed"] for ev in rng.get("events", []) if "fixed" in ev]
            ver = _v(version)
            if ver is None:
                continue
            for f in fixed:
                fv = _v(f)
                if fv is not None and fv > ver:
                    out.append(f)
    return sorted(set(out), key=lambda x: Version(x))


@dataclass
class Snapshot:
    source: str = "osv.dev /v1/query"
    collected_at: str = ""
    entries: dict[str, list[dict]] = field(default_factory=dict)  # "name==version" -> OSV records

    def to_json(self) -> dict:
        return {"source": self.source, "collected_at": self.collected_at, "entries": self.entries}

    @classmethod
    def load(cls, path: Path) -> "Snapshot":
        d = json.loads(path.read_text())
        return cls(d["source"], d["collected_at"], d["entries"])

    def save(self, path: Path) -> None:
        path.write_text(json.dumps(self.to_json(), indent=1, sort_keys=True))


class OfflineSource:
    """Replay advisories from a snapshot. Missing keys mean 'not collected', not 'not vulnerable'."""

    def __init__(self, snapshot: Snapshot):
        self.snapshot = snapshot

    def records(self, name: str, version: str) -> list[dict]:
        key = f"{name}=={version}"
        if key not in self.snapshot.entries:
            raise KeyError(f"{key} not in advisory snapshot (collected {self.snapshot.collected_at})")
        return self.snapshot.entries[key]


class OSVSource:
    """Query OSV per package version and record everything returned into a snapshot."""

    def __init__(self, snapshot: Snapshot | None = None, timeout: int = 30):
        self.snapshot = snapshot or Snapshot(collected_at=datetime.now(timezone.utc).isoformat(timespec="seconds"))
        self.timeout = timeout

    def records(self, name: str, version: str) -> list[dict]:
        key = f"{name}=={version}"
        if key in self.snapshot.entries:
            return self.snapshot.entries[key]
        body = json.dumps({"package": {"name": name, "ecosystem": "PyPI"}, "version": version}).encode()
        out: list[dict] = []
        page: str | None = None
        while True:
            payload = json.loads(body)
            if page:
                payload["page_token"] = page
            req = urllib.request.Request(OSV_QUERY, data=json.dumps(payload).encode(), headers={"Content-Type": "application/json"})
            for attempt in range(3):
                try:
                    with urllib.request.urlopen(req, timeout=self.timeout) as r:
                        resp = json.load(r)
                    break
                except Exception:
                    if attempt == 2:
                        raise
                    time.sleep(1 + attempt)
            out += resp.get("vulns", [])
            page = resp.get("next_page_token")
            if not page:
                break
        self.snapshot.entries[key] = out
        return out


# ---- severity ----
_TEXT = {"LOW": 3.0, "MODERATE": 5.5, "MEDIUM": 5.5, "HIGH": 7.5, "CRITICAL": 9.5}


def cvss3_base(vector: str) -> float | None:
    """CVSS v3.x base score from a vector string, or None if not v3."""
    if not vector.startswith("CVSS:3"):
        return None
    m = dict(p.split(":") for p in vector.split("/")[1:])
    try:
        av = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}[m["AV"]]
        ac = {"L": 0.77, "H": 0.44}[m["AC"]]
        changed = m["S"] == "C"
        pr = {"N": 0.85, "L": 0.68 if changed else 0.62, "H": 0.5 if changed else 0.27}[m["PR"]]
        ui = {"N": 0.85, "R": 0.62}[m["UI"]]
        cia = {"H": 0.56, "L": 0.22, "N": 0.0}
        iss = 1 - (1 - cia[m["C"]]) * (1 - cia[m["I"]]) * (1 - cia[m["A"]])
    except KeyError:
        return None
    impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 if changed else 6.42 * iss
    expl = 8.22 * av * ac * pr * ui
    if impact <= 0:
        return 0.0
    raw = min((impact + expl) * (1.08 if changed else 1), 10)
    import math

    return math.ceil(raw * 10 - 1e-9) / 10


def severity_of(record: dict) -> tuple[float | None, str]:
    """(score, provenance). Preserves where the number came from; None if unknown."""
    for s in record.get("severity", []):
        sc = cvss3_base(s.get("score", ""))
        if sc is not None:
            return sc, f"cvss3 vector ({s['score']})"
    text = (record.get("database_specific") or {}).get("severity")
    if text and text.upper() in _TEXT:
        return _TEXT[text.upper()], f"database_specific.severity={text} (mapped)"
    return None, "unknown"
