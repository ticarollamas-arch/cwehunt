"""CLI do testador de controle de acesso:  python3 -m cwehunt.authz_cli ..."""
from __future__ import annotations

import argparse
import json
import os
import sys
import time

from .authz import AuthzTester, parse_har
from .http import HttpClient
from .scope import OutOfScope, Scope

_COLOR = sys.stdout.isatty() and os.environ.get("NO_COLOR") is None
C = {k: (v if _COLOR else "") for k, v in {
    "g": "\033[38;5;79m", "c": "\033[38;5;45m", "m": "\033[38;5;245m",
    "b": "\033[1m", "r": "\033[0m", "red": "\033[38;5;197m", "o": "\033[38;5;208m"}.items()}

BANNER = r"""
   cwehunt authz · teste de controle de acesso (BOLA/IDOR)
   CyberHuntLab · use só com DUAS contas suas, em alvo autorizado
"""


def _session_from(arg: str | None, cookie: str | None, bearer: str | None) -> dict[str, str]:
    s: dict[str, str] = {}
    if arg:  # "Nome: valor"
        for part in arg.split("||"):
            if ":" in part:
                k, v = part.split(":", 1)
                s[k.strip()] = v.strip()
    if cookie:
        s["Cookie"] = cookie
    if bearer:
        s["Authorization"] = f"Bearer {bearer}"
    return s


def build_parser():
    p = argparse.ArgumentParser(
        prog="cwehunt.authz_cli",
        description="Testa controle de acesso reenviando seu próprio tráfego com outra sessão sua.")
    p.add_argument("har", help="arquivo .har exportado do navegador/Burp, navegando com a CONTA A")
    p.add_argument("-s", "--scope", required=True, help="arquivo de escopo autorizado")
    p.add_argument("--b-cookie", help="Cookie da CONTA B")
    p.add_argument("--b-bearer", help="token Bearer da CONTA B")
    p.add_argument("--b-header", help="headers de sessão da CONTA B, formato 'Nome: valor' (use || para vários)")
    p.add_argument("--a-cookie", help="Cookie da CONTA A (se o HAR não trouxer a sessão)")
    p.add_argument("--a-bearer", help="token Bearer da CONTA A")
    p.add_argument("--a-header", help="headers de sessão da CONTA A")
    p.add_argument("-r", "--rate", type=float, default=4)
    p.add_argument("--timeout", type=float, default=10)
    p.add_argument("--proxy")
    p.add_argument("-k", "--insecure", action="store_true")
    p.add_argument("--threshold", type=float, default=0.95, help="similaridade mínima para marcar BOLA (0-1)")
    p.add_argument("-o", "--output", default="resultados", help="pasta de saída")
    p.add_argument("-v", "--verbose", action="store_true")
    return p


def main(argv=None):
    args = build_parser().parse_args(argv)
    print(f"{C['g']}{BANNER}{C['r']}")

    session_b = _session_from(args.b_header, args.b_cookie, args.b_bearer)
    session_a = _session_from(args.a_header, args.a_cookie, args.a_bearer)
    if not session_b:
        print(f"{C['red']}Informe a sessão da conta B{C['r']} (--b-cookie, --b-bearer ou --b-header).")
        return 2

    try:
        scope = Scope.from_file(args.scope)
        cases = parse_har(args.har)
    except (OSError, OutOfScope, json.JSONDecodeError) as e:
        print(f"{C['red']}erro:{C['r']} {e}")
        return 2
    if not cases:
        print("Nenhuma requisição testável no HAR (só havia estáticos?).")
        return 1

    client = HttpClient(scope, args.rate, args.timeout, args.proxy, args.insecure)

    def on_result(res):
        tag = f"{C['red']}{C['b']}[BOLA]{C['r']}" if res.verdict == "bola-conta-b" else f"{C['o']}{C['b']}[SEM AUTH]{C['r']}"
        print(f"{tag} {C['b']}{res.case.method} {res.case.path}{C['r']}\n   {C['m']}{res.reason}{C['r']}")

    def on_log(m):
        if args.verbose:
            print(f"{C['m']}  · {m}{C['r']}")

    tester = AuthzTester(client, session_b, session_a, args.threshold, on_result, on_log)
    results = tester.run(cases)

    bolas = [r for r in results if r.verdict.startswith("bola")]
    os.makedirs(args.output, exist_ok=True)
    stamp = time.strftime("%Y%m%d-%H%M%S")
    out = os.path.join(args.output, f"authz-{stamp}.json")
    with open(out, "w", encoding="utf-8") as fh:
        json.dump({"meta": {"tool": "cwehunt authz", "generated_at": time.strftime("%Y-%m-%d %H:%M:%S"),
                            "tested": len(results), "findings": len(bolas),
                            "requests": client.requests_sent},
                   "findings": [r.to_dict() for r in bolas],
                   "all": [r.to_dict() for r in results]}, fh, ensure_ascii=False, indent=2)

    print(f"\n{C['g']}{C['b']}Concluído.{C['r']} {len(results)} endpoints testados · "
          f"{C['red'] if bolas else C['g']}{len(bolas)} possíveis falhas de controle de acesso{C['r']} · "
          f"{client.requests_sent} requisições")
    print(f"  {C['c']}→{C['r']} {out}")
    if bolas:
        print(f"\n{C['m']}Confirme cada achado manualmente: abra os dois navegadores lado a lado "
              f"e veja se a conta B realmente enxerga o dado da conta A antes de reportar.{C['r']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
