"""CLI do cwehunt."""
from __future__ import annotations

import argparse
import os
import sys
import threading

from . import __version__
from .engine import Engine
from .http import HttpClient
from .report import EXT, write_all
from .scope import OutOfScope, Scope
from .templates import SEVERITIES, filter_templates, load_all

HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT_TEMPLATES = os.path.join(os.path.dirname(HERE), "templates")

_COLOR = sys.stdout.isatty() and os.environ.get("NO_COLOR") is None
C = {k: (v if _COLOR else "") for k, v in {
    "g": "\033[38;5;79m", "c": "\033[38;5;45m", "m": "\033[38;5;245m", "b": "\033[1m", "r": "\033[0m",
    "critical": "\033[38;5;197m", "high": "\033[38;5;208m", "medium": "\033[38;5;220m",
    "low": "\033[38;5;79m", "info": "\033[38;5;75m"}.items()}

BANNER = r"""
   ______      ________   __  __            __
  / ____/ | /| / / ____/  / / / /_  ______  / /_
 / /    | |/ |/ / __/    / /_/ / / / / __ \/ __/
/ /___  |__/|__/ /___   / __  / /_/ / / / / /_
\____/        /_____/  /_/ /_/\__,_/_/ /_/\__/
"""

_print_lock = threading.Lock()


def out(msg=""):
    with _print_lock:
        sys.stdout.write("\r\033[K" if _COLOR else "")
        print(msg, flush=True)


def banner():
    print(f"{C['g']}{BANNER}{C['r']}{C['m']}  CyberHuntLab · motor de templates v{__version__}"
          f" · só bug bounty autorizado{C['r']}\n")


def build_parser():
    p = argparse.ArgumentParser(prog="cwehunt", description="Scanner por templates para bug bounty autorizado.")
    p.add_argument("-u", "--url", action="append", default=[], help="alvo (pode repetir)")
    p.add_argument("-l", "--list", help="arquivo com um alvo por linha")
    p.add_argument("-s", "--scope", help="arquivo de escopo autorizado (obrigatório para scan)")
    p.add_argument("-t", "--templates", action="append", help="pasta/arquivo de templates")
    p.add_argument("--tags", help="só templates com estas tags (vírgula)")
    p.add_argument("--exclude-tags", help="pular templates com estas tags")
    p.add_argument("--severity", help=f"filtrar severidade ({','.join(SEVERITIES)})")
    p.add_argument("--id", help="rodar só estes ids de template (vírgula)")
    p.add_argument("-c", "--concurrency", type=int, default=10)
    p.add_argument("-r", "--rate", type=float, default=5, help="requisições por segundo (total). Padrão 5")
    p.add_argument("--timeout", type=float, default=10)
    p.add_argument("--proxy", help="ex.: http://127.0.0.1:8080 (Burp)")
    p.add_argument("-k", "--insecure", action="store_true", help="não verificar certificado TLS")
    p.add_argument("-H", "--header", action="append", default=[], help="header extra 'Nome: valor' (ex.: header exigido pelo programa)")
    p.add_argument("--allow-intrusive", action="store_true", help="libera templates marcados como intrusivos")
    p.add_argument("-o", "--output", default="resultados", help="pasta de saída")
    p.add_argument("-f", "--format", default="json,md,html", help=f"formatos: {','.join(EXT)}")
    p.add_argument("--validate", action="store_true", help="só valida os templates e sai")
    p.add_argument("--list-templates", action="store_true", help="lista templates e sai")
    p.add_argument("--dry-run", action="store_true", help="mostra o que rodaria, sem enviar requisições")
    p.add_argument("-v", "--verbose", action="store_true")
    p.add_argument("--version", action="version", version=f"cwehunt {__version__}")
    return p


def read_targets(args):
    targets = list(args.url)
    if args.list:
        with open(args.list, encoding="utf-8") as fh:
            targets += [ln.strip() for ln in fh if ln.strip() and not ln.startswith("#")]
    fixed = []
    for t in targets:
        if "://" not in t:
            t = "https://" + t
        if t not in fixed:
            fixed.append(t)
    return fixed


def main(argv=None):
    args = build_parser().parse_args(argv)
    banner()
    tpl_paths = args.templates or [DEFAULT_TEMPLATES]
    templates, errors = load_all(tpl_paths)
    for e in errors:
        out(f"{C['critical']}[template inválido]{C['r']} {e}")
    if args.validate:
        out(f"{C['g']}{len(templates)} templates válidos{C['r']}, {len(errors)} com erro")
        return 1 if errors else 0

    split = lambda s: [x.strip() for x in s.split(",") if x.strip()] if s else None
    templates = filter_templates(templates, split(args.tags), split(args.exclude_tags),
                                 split(args.severity), split(args.id), args.allow_intrusive)
    if args.list_templates:
        for t in templates:
            i = t["info"]
            out(f"  {C[i['severity']]}{i['severity']:<9}{C['r']}{t['id']:<38}{C['m']}{i.get('cwe', ''):<10}{','.join(i['tags'])}{C['r']}")
        out(f"\n{len(templates)} templates")
        return 0

    targets = read_targets(args)
    if not targets:
        out("Informe um alvo com -u ou -l. Ajuda: cwehunt -h")
        return 2
    if not args.scope:
        out(f"{C['critical']}Escopo obrigatório.{C['r']} Crie um arquivo com os hosts autorizados pelo programa e use -s escopo.txt")
        return 2
    scope = Scope.from_file(args.scope)
    ok_targets = []
    for t in targets:
        try:
            scope.check_url(t)
            ok_targets.append(t)
        except OutOfScope as e:
            out(f"{C['high']}[pulado]{C['r']} {t} — {e}")
    if not ok_targets:
        out("Nenhum alvo dentro do escopo.")
        return 2
    formats = split(args.format) or ["json"]
    bad = [f for f in formats if f not in EXT]
    if bad:
        out(f"formato desconhecido: {bad}")
        return 2

    out(f"{C['c']}alvos{C['r']} {len(ok_targets)}  {C['c']}templates{C['r']} {len(templates)}  "
        f"{C['c']}rate{C['r']} {args.rate}/s  {C['c']}threads{C['r']} {args.concurrency}"
        f"{'  ' + C['high'] + 'INTRUSIVO LIBERADO' + C['r'] if args.allow_intrusive else ''}\n")
    if args.dry_run:
        for t in ok_targets:
            for tp in templates:
                out(f"  {t}  →  {tp['id']}")
        return 0

    extra = {}
    for h in args.header:
        if ":" in h:
            k, v = h.split(":", 1)
            extra[k.strip()] = v.strip()
    client = HttpClient(scope, args.rate, args.timeout, args.proxy, args.insecure, extra_headers=extra)

    def on_finding(f):
        sev = f"{C[f.severity]}{C['b']}[{f.severity.upper()}]{C['r']}"
        out(f"{sev} {C['b']}{f.name}{C['r']} {C['m']}{f.cwe}{C['r']}\n   ↳ {f.matched_at}")
        for r in f.reasons[:3]:
            out(f"     {C['m']}• {r}{C['r']}")
        for k, v in f.extracted.items():
            out(f"     {C['c']}{k}:{C['r']} {', '.join(v)[:120]}")

    def on_progress(done, total):
        if _COLOR:
            with _print_lock:
                pct = done * 100 // max(total, 1)
                bar = "█" * (pct // 4) + "░" * (25 - pct // 4)
                sys.stdout.write(f"\r\033[K{C['m']}{bar} {pct:3d}%  {done}/{total}  req:{client.requests_sent}{C['r']}")
                sys.stdout.flush()

    def on_log(msg):
        if args.verbose:
            out(f"{C['m']}  · {msg}{C['r']}")

    engine = Engine(client, templates, args.concurrency, on_finding, on_progress, on_log)
    try:
        findings = engine.run(ok_targets)
    except KeyboardInterrupt:
        engine.stop.set()
        findings = []
    stats = {"requests": client.requests_sent, "soft404_discarded": engine.discarded_soft404,
             "targets": ok_targets, "templates": len(templates)}
    paths = write_all(findings, args.output, formats, stats)
    out()
    out(f"{C['g']}{C['b']}Concluído.{C['r']} {len(findings)} achados · {client.requests_sent} requisições · "
        f"{engine.discarded_soft404} falsos positivos descartados")
    for p in paths:
        out(f"  {C['c']}→{C['r']} {p}")
    return 0
