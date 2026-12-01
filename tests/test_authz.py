"""Testes do authz: servidor com um endpoint vulnerável a BOLA e outro protegido."""
import json
import os
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from cwehunt.authz import AuthzTester, Case, dedupe, parse_har  # noqa: E402
from cwehunt.http import HttpClient  # noqa: E402
from cwehunt.scope import Scope  # noqa: E402

# Sessões de teste: dois "usuários" diferentes
TOK_A = "token-conta-a"
TOK_B = "token-conta-b"


class App(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _who(self):
        auth = self.headers.get("Authorization", "")
        if auth == f"Bearer {TOK_A}":
            return "A"
        if auth == f"Bearer {TOK_B}":
            return "B"
        return None

    def _json(self, code, obj):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        who = self._who()
        # VULNERÁVEL: devolve a fatura 1001 (da conta A) para qualquer sessão logada
        if path == "/api/invoices/1001":
            if who is None:
                return self._json(401, {"error": "login required"})
            return self._json(200, {"id": 1001, "owner": "A", "total": "R$ 2.500", "pdf": "..."})
        # PROTEGIDO: só a conta A vê o próprio perfil; B recebe o próprio, anônimo é negado
        if path == "/api/me":
            if who is None:
                return self._json(401, {"error": "login required"})
            return self._json(200, {"user": who, "email": f"{who}@teste.local"})
        # PÚBLICO de propósito
        if path == "/api/status":
            return self._json(200, {"status": "ok"})
        return self._json(404, {"error": "not found"})


def serve():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), App)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, f"http://127.0.0.1:{srv.server_address[1]}"


class Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv, cls.base = serve()

    def tester(self):
        client = HttpClient(Scope(["127.0.0.1"], []), rate=200, timeout=5)
        return AuthzTester(client, session_b={"Authorization": f"Bearer {TOK_B}"},
                           session_a={"Authorization": f"Bearer {TOK_A}"})

    def case(self, path):
        return Case("GET", self.base + path, {"authorization": f"Bearer {TOK_A}", "accept": "*/*"})

    def test_detects_bola(self):
        r = self.tester().test(self.case("/api/invoices/1001"))
        self.assertEqual(r.verdict, "bola-conta-b")
        self.assertGreaterEqual(r.similarity_b, 0.95)

    def test_protected_endpoint_is_ok(self):
        # /api/me devolve conteúdo diferente para cada conta -> não é BOLA
        r = self.tester().test(self.case("/api/me"))
        self.assertEqual(r.verdict, "ok")

    def test_public_endpoint_flagged_as_anon(self):
        r = self.tester().test(self.case("/api/status"))
        self.assertEqual(r.verdict, "bola-anonimo")

    def test_har_parsing_and_dedupe(self):
        har = {"log": {"entries": [
            {"request": {"method": "GET", "url": self.base + "/api/me",
                         "headers": [{"name": "Authorization", "value": f"Bearer {TOK_A}"}]}},
            {"request": {"method": "GET", "url": self.base + "/api/me",
                         "headers": []}},  # duplicata
            {"request": {"method": "GET", "url": self.base + "/app.js",
                         "headers": []}},  # estático, ignorado
        ]}}
        with tempfile.NamedTemporaryFile("w", suffix=".har", delete=False) as fh:
            json.dump(har, fh)
            path = fh.name
        try:
            cases = dedupe(parse_har(path))
            paths = [c.path for c in cases]
            self.assertIn("/api/me", paths)
            self.assertNotIn("/app.js", paths)
            self.assertEqual(len(cases), 1)
        finally:
            os.unlink(path)

    def test_auth_headers_are_swapped_not_merged(self):
        # a sessão de A não pode vazar para o teste da conta B
        t = self.tester()
        stripped = t._strip_auth({"authorization": f"Bearer {TOK_A}", "accept": "*/*"})
        self.assertNotIn("authorization", stripped)
        self.assertIn("accept", stripped)


if __name__ == "__main__":
    unittest.main()
