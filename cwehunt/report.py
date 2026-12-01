"""Relatórios: JSON, Markdown (pronto para colar no HackerOne/Bugcrowd), SARIF e HTML."""
from __future__ import annotations

import html
import json
import os
import time
from collections import Counter

from . import __version__

SEV_ORDER = ["critical", "high", "medium", "low", "info"]
SEV_COLOR = {"critical": "#ff3b5c", "high": "#ff8a3d", "medium": "#ffd23f",
             "low": "#3ddc97", "info": "#5aa9ff"}


def _meta(findings, stats):
    return {"tool": "cwehunt", "version": __version__,
            "generated_at": time.strftime("%Y-%m-%d %H:%M:%S"),
            "summary": dict(Counter(f.severity for f in findings)), **(stats or {})}


def write_json(findings, path, stats=None):
    with open(path, "w", encoding="utf-8") as fh:
        json.dump({"meta": _meta(findings, stats), "findings": [f.to_dict() for f in findings]},
                  fh, ensure_ascii=False, indent=2)


def write_markdown(findings, path, stats=None):
    m = _meta(findings, stats)
    out = [f"# Relatório cwehunt", "", f"Gerado em {m['generated_at']} · cwehunt {__version__}", "",
           "| Severidade | Qtd |", "|---|---|"]
    out += [f"| {s} | {m['summary'].get(s, 0)} |" for s in SEV_ORDER]
    for i, f in enumerate(findings, 1):
        out += ["", f"## {i}. [{f.severity.upper()}] {f.name}", "",
                f"- **Template:** `{f.template_id}`", f"- **CWE:** {f.cwe or '—'}",
                f"- **URL:** {f.matched_at}", f"- **Status:** {f.status}", "",
                "### Por que foi reportado", *[f"- {r}" for r in f.reasons]]
        if f.description:
            out += ["", "### Descrição", f.description]
        if f.evidence:
            out += ["", "### Evidência", "```", f.evidence, "```"]
        if f.extracted:
            out += ["", "### Dados extraídos", *[f"- **{k}:** {', '.join(v)}" for k, v in f.extracted.items()]]
        out += ["", "### Reproduzir", "```bash", f.curl, "```"]
        if f.remediation:
            out += ["", "### Correção sugerida", f.remediation]
        if f.references:
            out += ["", "### Referências", *[f"- {r}" for r in f.references]]
    out += ["", "> Verifique manualmente cada achado antes de reportar. Achado automático não é prova de impacto."]
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(out) + "\n")


def write_sarif(findings, path, stats=None):
    level = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}
    rules, seen = [], set()
    for f in findings:
        if f.template_id not in seen:
            seen.add(f.template_id)
            rules.append({"id": f.template_id, "name": f.name,
                          "shortDescription": {"text": f.name},
                          "fullDescription": {"text": f.description or f.name},
                          "help": {"text": f.remediation or ""},
                          "properties": {"tags": f.tags + ([f.cwe] if f.cwe else []),
                                         "security-severity": {"critical": "9.5", "high": "8.0",
                                                               "medium": "5.5", "low": "3.0",
                                                               "info": "0.0"}[f.severity]}})
    results = [{"ruleId": f.template_id, "level": level[f.severity],
                "message": {"text": f"{f.name}: " + "; ".join(f.reasons)},
                "locations": [{"physicalLocation": {"artifactLocation": {"uri": f.matched_at}}}]}
               for f in findings]
    doc = {"version": "2.1.0", "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
           "runs": [{"tool": {"driver": {"name": "cwehunt", "version": __version__, "rules": rules}},
                     "results": results}]}
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(doc, fh, indent=2, ensure_ascii=False)


def write_html(findings, path, stats=None):
    m = _meta(findings, stats)
    e = html.escape
    cards = "".join(
        f'<div class="stat" style="--c:{SEV_COLOR[s]}"><b>{m["summary"].get(s, 0)}</b><span>{s}</span></div>'
        for s in SEV_ORDER)
    items = []
    for f in findings:
        extra = "".join(f"<li><b>{e(k)}:</b> {e(', '.join(v))}</li>" for k, v in f.extracted.items())
        items.append(f"""
<details class="f" data-sev="{f.severity}" style="--c:{SEV_COLOR[f.severity]}">
 <summary><span class="sev">{f.severity}</span><span class="nm">{e(f.name)}</span>
 <span class="url">{e(f.matched_at)}</span></summary>
 <div class="body">
  <p class="meta"><code>{e(f.template_id)}</code> · {e(f.cwe or '—')} · HTTP {f.status}</p>
  <h4>Por que foi reportado</h4><ul>{''.join(f'<li>{e(r)}</li>' for r in f.reasons)}</ul>
  {f'<h4>Descrição</h4><p>{e(f.description)}</p>' if f.description else ''}
  {f'<h4>Evidência</h4><pre>{e(f.evidence)}</pre>' if f.evidence else ''}
  {f'<h4>Extraído</h4><ul>{extra}</ul>' if extra else ''}
  <h4>Reproduzir</h4><pre>{e(f.curl)}</pre>
  {f'<h4>Correção</h4><p>{e(f.remediation)}</p>' if f.remediation else ''}
 </div></details>""")
    filters = "".join(f'<button data-s="{s}" style="--c:{SEV_COLOR[s]}">{s}</button>' for s in SEV_ORDER)
    doc = f"""<!DOCTYPE html><html lang="pt-BR"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>cwehunt · relatório</title>
<style>
:root{{--bg:#0b0f14;--panel:#121821;--line:#1f2a37;--tx:#d7e1ec;--mut:#7f8ea3;--acc:#3ddc97}}
*{{box-sizing:border-box}}body{{margin:0;background:var(--bg);color:var(--tx);font:15px/1.5 ui-sans-serif,system-ui,Segoe UI,Roboto,sans-serif}}
header{{padding:28px 32px;border-bottom:1px solid var(--line);background:linear-gradient(180deg,#0f1620,#0b0f14)}}
h1{{margin:0;font:700 22px ui-monospace,monospace;letter-spacing:.5px}}h1 span{{color:var(--acc)}}
.sub{{color:var(--mut);font-size:13px;margin-top:4px}}
.stats{{display:grid;grid-template-columns:repeat(5,1fr);gap:12px;padding:20px 32px}}
.stat{{background:var(--panel);border:1px solid var(--line);border-top:3px solid var(--c);border-radius:10px;padding:14px}}
.stat b{{display:block;font-size:26px}}.stat span{{color:var(--mut);text-transform:uppercase;font-size:12px;letter-spacing:1px}}
.bar{{padding:0 32px 12px;display:flex;gap:8px;flex-wrap:wrap}}
.bar button{{background:transparent;color:var(--tx);border:1px solid var(--line);border-radius:999px;padding:5px 12px;cursor:pointer;font-size:12px;text-transform:uppercase}}
.bar button.off{{opacity:.35}}.bar button{{border-color:var(--c)}}
main{{padding:0 32px 40px}}
.f{{background:var(--panel);border:1px solid var(--line);border-left:4px solid var(--c);border-radius:10px;margin:10px 0}}
.f summary{{display:flex;gap:12px;align-items:center;padding:12px 16px;cursor:pointer;list-style:none}}
.sev{{color:var(--c);font:700 11px ui-monospace,monospace;text-transform:uppercase;min-width:70px}}
.nm{{font-weight:600}}.url{{color:var(--mut);font:12px ui-monospace,monospace;margin-left:auto;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;max-width:45%}}
.body{{padding:0 16px 16px}}h4{{margin:14px 0 6px;font-size:13px;color:var(--acc);text-transform:uppercase;letter-spacing:1px}}
pre{{background:#070a0e;border:1px solid var(--line);border-radius:8px;padding:10px;overflow:auto;font:12px ui-monospace,monospace;white-space:pre-wrap;word-break:break-all}}
.meta{{color:var(--mut);font-size:13px}}code{{font-family:ui-monospace,monospace}}
.empty{{color:var(--mut);padding:40px;text-align:center}}
footer{{color:var(--mut);font-size:12px;padding:0 32px 32px}}
@media(max-width:700px){{.stats{{grid-template-columns:repeat(3,1fr)}}.url{{display:none}}}}
</style></head><body>
<header><h1><span>cwe</span>hunt · relatório</h1>
<div class="sub">Gerado em {e(m['generated_at'])} · v{__version__} · {m.get('requests', 0)} requisições · {m.get('soft404_discarded', 0)} falsos positivos descartados (soft-404)</div></header>
<section class="stats">{cards}</section><div class="bar">{filters}</div>
<main>{''.join(items) or '<p class="empty">Nenhum achado.</p>'}</main>
<footer>Achados automáticos precisam de verificação manual antes de qualquer reporte. Use somente em alvos autorizados.</footer>
<script>
document.querySelectorAll('.bar button').forEach(b=>b.onclick=()=>{{b.classList.toggle('off');
const off=[...document.querySelectorAll('.bar button.off')].map(x=>x.dataset.s);
document.querySelectorAll('.f').forEach(f=>f.style.display=off.includes(f.dataset.sev)?'none':'')}});
</script></body></html>"""
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(doc)


WRITERS = {"json": write_json, "md": write_markdown, "sarif": write_sarif, "html": write_html}
EXT = {"json": "json", "md": "md", "sarif": "sarif", "html": "html"}


def write_all(findings, outdir, formats, stats=None):
    os.makedirs(outdir, exist_ok=True)
    stamp = time.strftime("%Y%m%d-%H%M%S")
    paths = []
    for fmt in formats:
        p = os.path.join(outdir, f"cwehunt-{stamp}.{EXT[fmt]}")
        WRITERS[fmt](findings, p, stats)
        paths.append(p)
    return paths
