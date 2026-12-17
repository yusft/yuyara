"""JSON kural dosyalarını yükler ve string tanımlarını bayt regex'lerine derler.

Tanımlar:
  {"text": "...", "nocase": true, "wide": true, "offset": 0}
  {"hex": "4D 5A ?? 00"}                  ?? = herhangi bir bayt
  {"regex": "...", "nocase": true}
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path

from .condition import Pred, parse


@dataclass
class String:
    id: str
    rx: re.Pattern
    offset: int | None = None   # verilirse yalnızca bu konumda aranır


@dataclass
class Rule:
    id: str
    title: str
    severity: str
    strings: list[String]
    condition: Pred
    entropy_min: float | None = None
    source: str = ""


def _compile(sid: str, spec: dict) -> String:
    flags = re.DOTALL | (re.I if spec.get("nocase") else 0)
    if "text" in spec:
        raw = spec["text"].encode("utf-8")
        if spec.get("wide"):  # UTF-16LE: her karakterden sonra \x00
            pat = b"".join(re.escape(bytes([c])) + b"\\x00" for c in raw)
        else:
            pat = re.escape(raw)
    elif "hex" in spec:
        parts = spec["hex"].split()
        pat = b"".join(b"." if p == "??" else re.escape(bytes([int(p, 16)])) for p in parts)
    elif "regex" in spec:
        pat = spec["regex"].encode("utf-8")
    else:
        raise ValueError(f"{sid}: text/hex/regex gerekli")
    return String(sid, re.compile(pat, flags), spec.get("offset"))


def build(d: dict, source: str = "") -> Rule:
    strings = [_compile(k, v) for k, v in d.get("strings", {}).items()]
    ids = [s.id for s in strings]
    return Rule(d["id"], d.get("title", d["id"]), d.get("severity", "medium"), strings,
                parse(d.get("condition", "any of them"), ids), d.get("entropy_min"), source)


def load(path: str | Path) -> list[Rule]:
    """Bir .json dosyası (tek kural ya da liste) veya klasör."""
    p = Path(path)
    files = sorted(p.glob("*.json")) if p.is_dir() else [p]
    rules = []
    for f in files:
        data = json.loads(f.read_text(encoding="utf-8"))
        for d in (data if isinstance(data, list) else [data]):
            try:
                rules.append(build(d, str(f)))
            except (ValueError, KeyError, re.error) as e:
                raise ValueError(f"{f.name}: {d.get('id', '?')}: {e}") from e
    return rules
