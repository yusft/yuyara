"""Komut satırı: yuyara <klasör|dosya> [--rules yol] [--json]. Eşleşme varsa çıkış kodu 1."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .rules import load
from .scan import scan_path

_DEFAULT_RULES = Path(__file__).resolve().parent.parent / "rules"
_SEV = {"high": "YUKSEK", "medium": "ORTA", "low": "DUSUK"}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="yuyara", description="Kural tabanlı zararlı dosya tarayıcı")
    ap.add_argument("target", help="Taranacak klasör veya dosya")
    ap.add_argument("--rules", default=str(_DEFAULT_RULES), help="Kural dosyası veya klasörü")
    ap.add_argument("--max-mb", type=int, default=32, help="Bundan büyük dosyaları atla")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except (AttributeError, ValueError):
        pass

    try:
        rules = load(args.rules)
    except ValueError as e:
        print(f"Kural hatasi: {e}", file=sys.stderr)
        return 2
    # Kural dosyaları kendi imzalarını içerir; kendini bulmasın.
    matches, skipped = [], []
    for kind, item, why in scan_path(args.target, rules, args.max_mb * 1024 * 1024, {args.rules}):
        (matches if kind == "match" else skipped).append(item if kind == "match" else (item, why))

    if args.json:
        print(json.dumps({"rules": len(rules), "matches": [m.__dict__ for m in matches],
                          "skipped": [{"path": p, "reason": r} for p, r in skipped]},
                         ensure_ascii=False, indent=2))
    else:
        print(f"{len(rules)} kural, {len(matches)} eslesme, {len(skipped)} dosya atlandi")
        print("=" * 64)
        for m in sorted(matches, key=lambda x: ["high", "medium", "low"].index(x.severity)):
            print(f"[{_SEV[m.severity]:6}] {m.title}  ({m.rule})")
            print(f"         {m.path}")
            print(f"         sha256 {m.sha256}")
            print("         " + ", ".join(f"{k}@{v}" for k, v in m.strings.items()))
    return 1 if matches else 0


if __name__ == "__main__":
    raise SystemExit(main())
