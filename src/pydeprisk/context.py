"""Application context: which packages does the application's own code import?"""
from __future__ import annotations

import ast
import sys
from pathlib import Path


def app_imports(src_dirs: list[Path]) -> set[str]:
    names: set[str] = set()
    for d in src_dirs:
        files = [d] if d.is_file() else d.rglob("*.py")
        for f in files:
            if any(part in {".venv", "venv", "node_modules", "__pycache__"} for part in f.parts):
                continue
            try:
                tree = ast.parse(f.read_text(), filename=str(f))
            except (SyntaxError, UnicodeDecodeError):
                continue
            for n in ast.walk(tree):
                if isinstance(n, ast.Import):
                    names |= {a.name.split(".")[0] for a in n.names}
                elif isinstance(n, ast.ImportFrom) and n.module and n.level == 0:
                    names.add(n.module.split(".")[0])
    return names - set(sys.stdlib_module_names)


def load_kev(path: Path | None) -> set[str]:
    """CISA KEV style list: a JSON array of CVE ids, or the official catalog JSON."""
    if not path:
        return set()
    import json

    data = json.loads(path.read_text())
    if isinstance(data, dict) and "vulnerabilities" in data:
        return {v["cveID"] for v in data["vulnerabilities"]}
    return set(data)
