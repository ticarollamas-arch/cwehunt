"""cwehunt authz — testador de controle de acesso por comparação (BOLA/IDOR, OWASP API1).

Ideia (igual ao Autorize/Auth Analyzer do Burp, porém em Python puro):
  1. Você navega no app com a CONTA A (sua, de teste) e exporta o tráfego em HAR.
  2. A ferramenta reenvia cada requisição três vezes:
       - com a sessão da CONTA B (sua, de teste)  -> deveria ser NEGADO
       - sem nenhuma sessão (anônimo)             -> deveria ser NEGADO
       - com a própria CONTA A (controle)         -> deveria ser PERMITIDO
  3. Compara as respostas. Se B (ou anônimo) recebe o MESMO conteúdo que A,
     é um forte sinal de controle de acesso quebrado (BOLA/IDOR).

Só funciona com DUAS contas suas, de teste, e dentro do escopo autorizado.
Não burla autenticação: apenas repete, com outra sessão sua, requisições que
você mesma já fez.
"""
from __future__ import annotations

import base64
import json
from dataclasses import dataclass, field
from difflib import SequenceMatcher
from urllib.parse import urlsplit

from .http import HttpClient, Response
from .scope import OutOfScope, Scope

# Requisições que não valem a pena testar (estáticos e navegação)
SKIP_EXT = (".css", ".js", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico",
            ".woff", ".woff2", ".ttf", ".map", ".webp", ".mp4", ".avif")
# Headers que carregam identidade e que trocamos por sessão (não repassar os de A)
AUTH_HEADERS = {"authorization", "cookie", "x-api-key", "x-auth-token",
                "x-csrf-token", "x-xsrf-token", "authentication"}


@dataclass
class Case:
    method: str
    url: str
    headers: dict[str, str]
    body: str | None = None

    @property
    def path(self) -> str:
        return urlsplit(self.url).path


@dataclass
class AuthzResult:
    case: Case
    baseline: Response          # conta A (controle)
    as_b: Response              # conta B
    as_anon: Response           # anônimo
    verdict: str                # "bola-conta-b", "bola-anonimo", "ok", "inconclusivo"
    similarity_b: float
    similarity_anon: float
    reason: str

    def to_dict(self):
        return {
            "method": self.case.method, "url": self.case.url, "verdict": self.verdict,
            "similarity_conta_b": round(self.similarity_b, 3),
            "similarity_anonimo": round(self.similarity_anon, 3),
            "reason": self.reason,
            "status": {"conta_a": self.baseline.status, "conta_b": self.as_b.status,
                       "anonimo": self.as_anon.status},
            "curl_conta_b": self.as_b.curl(),
        }


def parse_har(path: str) -> list[Case]:
    """Lê um arquivo .har exportado pelo navegador ou pelo Burp."""
    with open(path, encoding="utf-8") as fh:
        data = json.load(fh)
    cases: list[Case] = []
    for entry in data.get("log", {}).get("entries", []):
        req = entry.get("request", {})
        url = req.get("url", "")
        method = req.get("method", "GET").upper()
        if not url or urlsplit(url).path.lower().endswith(SKIP_EXT):
            continue
        headers = {h["name"].lower(): h["value"]
                   for h in req.get("headers", []) if not h["name"].startswith(":")}
        body = None
        pd = req.get("postData")
        if pd:
            body = pd.get("text")
            if body is None and pd.get("params"):
                body = "&".join(f"{p['name']}={p.get('value','')}" for p in pd["params"])
        cases.append(Case(method, url, headers, body))
    return cases


def dedupe(cases: list[Case]) -> list[Case]:
    """Tira duplicatas por (método, caminho sem querystring) para não repetir teste."""
    seen, out = set(), []
    for c in cases:
        key = (c.method, c.path)
        if key not in seen:
            seen.add(key)
            out.append(c)
    return out


class AuthzTester:
    def __init__(self, client: HttpClient, session_b: dict[str, str],
                 session_a: dict[str, str] | None = None,
                 similarity_threshold: float = 0.95,
                 on_result=None, on_log=None):
        """
        session_b / session_a: headers de sessão de cada conta sua, ex.:
            {"Cookie": "session=..."}  ou  {"Authorization": "Bearer ..."}
        """
        self.client = client
        self.session_b = session_b
        self.session_a = session_a or {}
        self.threshold = similarity_threshold
        self.on_result = on_result or (lambda r: None)
        self.on_log = on_log or (lambda m: None)

    @staticmethod
    def _strip_auth(headers: dict[str, str]) -> dict[str, str]:
        return {k: v for k, v in headers.items() if k.lower() not in AUTH_HEADERS}

    @staticmethod
    def _similar(a: Response, b: Response) -> float:
        if a.status != b.status:
            return 0.0
        if not a.body and not b.body:
            return 1.0
        # amostra para não comparar megabytes
        sa, sb = a.body[:20000], b.body[:20000]
        return SequenceMatcher(None, sa, sb).ratio()

    def _send(self, case: Case, session: dict[str, str]) -> Response:
        headers = self._strip_auth(case.headers)
        headers.update(session)
        return self.client.request(case.method, case.url, headers, case.body)

    def test(self, case: Case) -> AuthzResult | None:
        try:
            self.client.scope.check_url(case.url)
        except OutOfScope as e:
            self.on_log(f"fora do escopo, pulado: {e}")
            return None

        base = self._send(case, self.session_a)   # conta A = controle
        if base.error:
            self.on_log(f"controle falhou em {case.url}: {base.error}")
            return None

        as_b = self._send(case, self.session_b)
        as_anon = self._send(case, {})

        sim_b = self._similar(base, as_b)
        sim_anon = self._similar(base, as_anon)

        # Só interessa quando o controle (A) foi de fato autorizado (2xx com corpo)
        authorized_baseline = 200 <= base.status < 300
        verdict, reason = "ok", "conta B e anônimo foram negados (comportamento esperado)"

        if not authorized_baseline:
            verdict = "inconclusivo"
            reason = f"a própria conta A não teve acesso 2xx (status {base.status}); nada a comparar"
        elif as_anon.status == base.status and sim_anon >= self.threshold:
            verdict = "bola-anonimo"
            reason = (f"requisição anônima recebeu a mesma resposta da conta A "
                      f"(status {as_anon.status}, {sim_anon:.0%} igual) — endpoint sem autenticação")
        elif as_b.status == base.status and sim_b >= self.threshold:
            verdict = "bola-conta-b"
            reason = (f"conta B recebeu a mesma resposta da conta A "
                      f"(status {as_b.status}, {sim_b:.0%} igual) — possível BOLA/IDOR")

        res = AuthzResult(case, base, as_b, as_anon, verdict, sim_b, sim_anon, reason)
        if verdict.startswith("bola"):
            self.on_result(res)
        return res

    def run(self, cases: list[Case]) -> list[AuthzResult]:
        cases = dedupe(cases)
        self.on_log(f"{len(cases)} requisições únicas a testar")
        out = []
        for c in cases:
            r = self.test(c)
            if r:
                out.append(r)
        return out
