"""Matchers e extractors no estilo Nuclei. Cada matcher devolve (bateu, motivo, evidência)
para que todo achado explique POR QUE foi reportado — nada de caixa-preta."""
from __future__ import annotations

import re

from .http import Response


def _snippet(text: str, start: int, end: int, ctx: int = 60) -> str:
    a, b = max(0, start - ctx), min(len(text), end + ctx)
    return ("…" if a else "") + text[a:b].replace("\r", "") + ("…" if b < len(text) else "")


def run_matcher(m: dict, r: Response) -> tuple[bool, str, str]:
    mtype = m.get("type", "word")
    part = m.get("part", "body")
    cond = m.get("condition", "or")
    negative = bool(m.get("negative", False))
    text = r.part(part)
    hits: list[tuple[str, str]] = []  # (descrição, evidência)
    total = 0

    if mtype == "status":
        total = 1
        if r.status in m.get("status", []):
            hits.append((f"status {r.status} ∈ {m['status']}", f"HTTP {r.status}"))
    elif mtype == "size":
        total = 1
        if len(r.body) in m.get("size", []):
            hits.append((f"tamanho {len(r.body)} ∈ {m['size']}", ""))
    elif mtype == "word":
        words = m.get("words", [])
        total = len(words)
        ci = m.get("case_insensitive", True)
        hay = text.lower() if ci else text
        for w in words:
            idx = hay.find(w.lower() if ci else w)
            if idx >= 0:
                hits.append((f"{part} contém {w!r}", _snippet(text, idx, idx + len(w))))
    elif mtype == "regex":
        pats = m.get("regex", [])
        total = len(pats)
        for p in pats:
            mo = re.search(p, text, re.M)
            if mo:
                hits.append((f"{part} casa /{p}/", _snippet(text, mo.start(), mo.end())))
    else:
        raise ValueError(f"tipo de matcher desconhecido: {mtype}")

    ok = (len(hits) == total and total > 0) if cond == "and" else bool(hits)
    if negative:
        ok = not ok
        reason = f"NÃO encontrado em {part}: " + ", ".join(
            map(repr, m.get("words") or m.get("regex") or m.get("status") or [])) if ok else ""
        return ok, reason, ""
    return ok, "; ".join(h[0] for h in hits) if ok else "", " | ".join(h[1] for h in hits if h[1])[:600] if ok else ""


def run_extractor(e: dict, r: Response) -> list[str]:
    etype = e.get("type", "regex")
    if etype == "header":
        v = r.headers.get(e.get("header", "").lower())
        return [v] if v else []
    text = r.part(e.get("part", "body"))
    group = int(e.get("group", 0))
    out: list[str] = []
    for p in e.get("regex", []):
        for mo in re.finditer(p, text, re.M):
            try:
                val = mo.group(group).strip()
            except IndexError:
                val = mo.group(0).strip()
            if val and val not in out:
                out.append(val)
    return out[:20]
