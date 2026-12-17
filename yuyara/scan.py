"""Bayt dizisi ya da klasör üzerinde kuralları çalıştırır."""
from __future__ import annotations

import hashlib
import math
import os
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

from .rules import Rule


@dataclass
class Match:
    rule: str
    title: str
    severity: str
    path: str = ""
    sha256: str = ""
    strings: dict[str, int] = field(default_factory=dict)  # string kimliği -> ilk ofset


def entropy(data: bytes) -> float:
    """Shannon entropisi, bayt başına bit (0-8). Şifreli/sıkıştırılmış veri ~8'e yakındır."""
    if not data:
        return 0.0
    n = len(data)
    return -sum(c / n * math.log2(c / n) for c in Counter(data).values())


def match_bytes(data: bytes, rules: list[Rule]) -> list[Match]:
    out, ent = [], None
    for rule in rules:
        hit: dict[str, int] = {}
        for s in rule.strings:
            m = s.rx.match(data, s.offset) if s.offset is not None else s.rx.search(data)
            if m:
                hit[s.id] = m.start()
        if not rule.condition(set(hit)):
            continue
        if rule.entropy_min is not None:
            ent = entropy(data) if ent is None else ent
            if ent < rule.entropy_min:
                continue
        out.append(Match(rule.id, rule.title, rule.severity, strings=hit))
    return out


def scan_path(root: str | Path, rules: list[Rule], max_size: int = 32 * 1024 * 1024,
              skip: set[str] | None = None):
    """Eşleşmeleri ve atlanan (çok büyük/okunamayan) dosyaları üretir."""
    skip = {os.path.normcase(os.path.abspath(p)) for p in (skip or set())}
    root = Path(root)
    files = [root] if root.is_file() else (Path(d) / f for d, _, fs in os.walk(root) for f in fs)
    for f in files:
        full = os.path.normcase(os.path.abspath(f))
        if full in skip or any(full.startswith(s + os.sep) for s in skip) or f.is_symlink():
            continue
        try:
            if f.stat().st_size > max_size:
                yield "skip", str(f), "çok büyük"
                continue
            data = f.read_bytes()
        except OSError as e:
            yield "skip", str(f), e.strerror or "okunamadı"
            continue
        found = match_bytes(data, rules)
        if found:
            digest = hashlib.sha256(data).hexdigest()
            for m in found:
                m.path, m.sha256 = str(f), digest
                yield "match", m, None
