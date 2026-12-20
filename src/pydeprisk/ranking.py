"""Evaluate rankings against an expert-labelled priority file (CSV: package,advisory_id,priority).

priority: integer, 1 = most urgent. Labels must be produced independently of the scoring weights.
"""
from __future__ import annotations

import csv
from pathlib import Path


def load_labels(path: Path) -> dict[tuple[str, str], int]:
    with path.open() as f:
        return {(r["package"], r["advisory_id"]): int(r["priority"]) for r in csv.DictReader(f)}


def top_k_overlap(order: list[tuple[str, str]], labels: dict[tuple[str, str], int], k: int) -> float:
    gold = [p for p, _ in sorted(labels.items(), key=lambda kv: kv[1])][:k]
    got = [o for o in order if o in labels][:k]
    return len(set(gold) & set(got)) / max(len(gold), 1)


def kendall_tau(order: list[tuple[str, str]], labels: dict[tuple[str, str], int]) -> float | None:
    items = [o for o in order if o in labels]
    n = len(items)
    if n < 2:
        return None
    pos = {o: i for i, o in enumerate(items)}
    c = d = 0
    for i in range(n):
        for j in range(i + 1, n):
            a, b = items[i], items[j]
            gl = labels[a] - labels[b]
            if gl == 0:
                continue
            if (gl < 0) == (pos[a] < pos[b]):
                c += 1
            else:
                d += 1
    return (c - d) / (c + d) if (c + d) else None
