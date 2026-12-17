"""YARA tarzı koşul ifadesi: $a and ($b or not $c), any/all/N of them, N of ($a, $b).

İfade bir kez ayrıştırılır, eşleşen string kimlikleri kümesi üzerinde çağrılan bir
fonksiyona dönüşür.
"""
from __future__ import annotations

import re
from typing import Callable

Pred = Callable[[set[str]], bool]
_TOKEN = re.compile(r"\s*(\(|\)|,|\$\w*\*?|\w+)")


def _tokens(text: str) -> list[str]:
    pos, out = 0, []
    text = text.strip()
    while pos < len(text):
        m = _TOKEN.match(text, pos)
        if not m:
            raise ValueError(f"koşulda anlaşılmayan yer: {text[pos:]!r}")
        out.append(m.group(1))
        pos = m.end()
    return out


def parse(text: str, ids: list[str]) -> Pred:
    toks = _tokens(text)
    i = 0

    def peek():
        return toks[i] if i < len(toks) else None

    def take(expected=None):
        nonlocal i
        tok = peek()
        if tok is None or (expected and tok.lower() != expected):
            raise ValueError(f"'{expected or 'ifade'}' bekleniyordu, gelen: {tok}")
        i += 1
        return tok

    def select(tok: str) -> list[str]:
        """$a* gibi joker kimlikleri tanımlı kimliklere açar."""
        if tok.endswith("*"):
            got = [x for x in ids if x.startswith(tok[:-1])]
        else:
            got = [tok] if tok in ids else []
        if not got:
            raise ValueError(f"tanımsız string: {tok}")
        return got

    def quantified(q: str) -> Pred:
        take("of")
        if peek() and peek().lower() == "them":
            take()
            group = list(ids)
        else:
            take("(")
            group = select(take())
            while peek() == ",":
                take()
                group += select(take())
            take(")")
        need = len(group) if q == "all" else 1 if q == "any" else int(q)
        return lambda hit: sum(g in hit for g in group) >= need

    def atom() -> Pred:
        tok = take()
        low = tok.lower()
        if tok == "(":
            inner = expr()
            take(")")
            return inner
        if low in ("any", "all") or tok.isdigit():
            return quantified(low)
        if tok.startswith("$"):
            group = select(tok)
            return lambda hit: any(g in hit for g in group)
        raise ValueError(f"beklenmeyen: {tok}")

    def negation() -> Pred:
        if peek() and peek().lower() == "not":
            take()
            inner = negation()
            return lambda hit: not inner(hit)
        return atom()

    def conj() -> Pred:
        left = negation()
        while peek() and peek().lower() == "and":
            take()
            right, prev = negation(), left
            left = lambda hit, a=prev, b=right: a(hit) and b(hit)
        return left

    def expr() -> Pred:
        left = conj()
        while peek() and peek().lower() == "or":
            take()
            right, prev = conj(), left
            left = lambda hit, a=prev, b=right: a(hit) or b(hit)
        return left

    result = expr()
    if peek() is not None:
        raise ValueError(f"fazladan: {peek()}")
    return result
