"""Carrega e valida templates. Formato JSON (biblioteca padrão); YAML também é aceito
se o PyYAML estiver instalado — é opcional."""
from __future__ import annotations

import json
import os
import re

SEVERITIES = ["info", "low", "medium", "high", "critical"]
MATCHER_TYPES = {"word", "regex", "status", "size"}

try:  # opcional
    import yaml  # type: ignore
except Exception:  # pragma: no cover
    yaml = None


class TemplateError(Exception):
    pass


def validate(t: dict, src: str = "") -> dict:
    where = f"[{src}] " if src else ""
    if not re.fullmatch(r"[a-z0-9][a-z0-9-]{2,80}", str(t.get("id", ""))):
        raise TemplateError(f"{where}id inválido (use minúsculas, números e hífen)")
    info = t.get("info") or {}
    if not info.get("name"):
        raise TemplateError(f"{where}info.name é obrigatório")
    if info.get("severity") not in SEVERITIES:
        raise TemplateError(f"{where}info.severity deve ser um de {SEVERITIES}")
    reqs = t.get("requests")
    if not reqs:
        raise TemplateError(f"{where}requests vazio")
    for i, rq in enumerate(reqs):
        if not rq.get("path"):
            raise TemplateError(f"{where}requests[{i}].path vazio")
        if rq.get("method", "GET").upper() not in ("GET", "HEAD", "OPTIONS") and not t.get("intrusive"):
            raise TemplateError(f"{where}método {rq['method']} exige \"intrusive\": true no template")
        if not rq.get("matchers"):
            raise TemplateError(f"{where}requests[{i}] sem matchers")
        for m in rq["matchers"]:
            if m.get("type") not in MATCHER_TYPES:
                raise TemplateError(f"{where}matcher com tipo inválido: {m.get('type')}")
            for p in m.get("regex", []):
                try:
                    re.compile(p)
                except re.error as e:
                    raise TemplateError(f"{where}regex inválida {p!r}: {e}")
    t.setdefault("intrusive", False)
    info.setdefault("tags", [])
    return t


def load_file(path: str) -> dict:
    with open(path, encoding="utf-8") as fh:
        if path.endswith((".yaml", ".yml")):
            if yaml is None:
                raise TemplateError(f"{path}: instale PyYAML para usar templates YAML, ou use JSON")
            data = yaml.safe_load(fh)
        else:
            data = json.load(fh)
    return validate(data, os.path.basename(path))


def load_all(paths: list[str]) -> tuple[list[dict], list[str]]:
    templates, errors, seen = [], [], set()
    files: list[str] = []
    for p in paths:
        if os.path.isdir(p):
            for root, _, names in os.walk(p):
                files += [os.path.join(root, n) for n in sorted(names)
                          if n.endswith((".json", ".yaml", ".yml"))]
        else:
            files.append(p)
    for f in sorted(files):
        try:
            t = load_file(f)
        except (TemplateError, json.JSONDecodeError, OSError) as e:
            errors.append(f"{f}: {e}")
            continue
        if t["id"] in seen:
            errors.append(f"{f}: id duplicado {t['id']}")
            continue
        seen.add(t["id"])
        templates.append(t)
    return templates, errors


def filter_templates(templates, tags=None, exclude_tags=None, severities=None, ids=None,
                     allow_intrusive=False):
    out = []
    for t in templates:
        ttags = set(t["info"].get("tags", []))
        if t.get("intrusive") and not allow_intrusive:
            continue
        if ids and t["id"] not in ids:
            continue
        if tags and not ttags & set(tags):
            continue
        if exclude_tags and ttags & set(exclude_tags):
            continue
        if severities and t["info"]["severity"] not in severities:
            continue
        out.append(t)
    return out
