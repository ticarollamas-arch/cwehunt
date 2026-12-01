"""Testes contra servidores locais. Rode: python3 -m unittest discover -s tests -v"""
import json
import os
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from cwehunt.engine import Engine  # noqa: E402
from cwehunt.http import HttpClient  # noqa: E402
from cwehunt.scope import OutOfScope, Scope  # noqa: E402
from cwehunt.templates import filter_templates, load_all  # noqa: E402

TPL = os.path.join(ROOT, "templates")


class Vulnerable(BaseHTTPRequestHandler):
    """Site propositalmente vulnerável."""
    def log_message(self, *a):
        pass

    def _send(self, code, body=b"", ctype="text/html", headers=None):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Server", "nginx/1.18.0")
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        q = parse_qs(u.query)
        origin = self.headers.get("Origin")
        if u.path == "/.git/config":
            return self._send(200, b"[core]\n\trepositoryformatversion = 0\n[remote \"origin\"]\n\turl = https://github.com/acme/app.git\n", "text/plain")
        if u.path == "/.env":
            return self._send(200, b"APP_NAME=acme\nDB_PASSWORD=supersecret\n", "text/plain")
        if u.path == "/" and "next" in q:
            return self._send(302, headers={"Location": q["next"][0]})
        if u.path == "/":
            h = {"Set-Cookie": "session=abc; Path=/"}
            if origin:
                h.update({"Access-Control-Allow-Origin": origin, "Access-Control-Allow-Credentials": "true"})
            return self._send(200, b"<html><body>home</body></html>", headers=h)
        if u.path == "/evil-redirect":
            return self._send(302, headers={"Location": "http://out-of-scope.invalid/"})
        return self._send(404, b"<html>not found</html>")


class SoftCatchAll(BaseHTTPRequestHandler):
    """Responde 200 com a mesma página para QUALQUER caminho (soft-404)."""
    def log_message(self, *a):
        pass

    def do_GET(self):
        # conteúdo "armadilha": casaria com os matchers de .git e .env se não houvesse anti soft-404
        body = f"[core]\nrepositoryformatversion = 0\nDB_PASSWORD=x\nAPP_NAME=app\ncaminho: {self.path}\n".encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Strict-Transport-Security", "max-age=1")
        self.end_headers()
        self.wfile.write(body)


def serve(handler):
    srv = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, f"http://127.0.0.1:{srv.server_address[1]}"


class Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.templates, errs = load_all([TPL])
        assert not errs, errs
        cls.vuln, cls.vuln_url = serve(Vulnerable)
        cls.soft, cls.soft_url = serve(SoftCatchAll)

    def scan(self, url):
        client = HttpClient(Scope(["127.0.0.1"], []), rate=200, timeout=5)
        eng = Engine(client, filter_templates(self.templates), concurrency=8)
        return eng.run([url]), eng, client

    def test_finds_real_issues(self):
        findings, _, _ = self.scan(self.vuln_url)
        ids = {f.template_id for f in findings}
        for expected in ["git-config-exposed", "env-file-exposed", "cors-origin-reflection",
                         "open-redirect-params", "missing-hsts", "cookie-without-secure-httponly",
                         "server-version-disclosure"]:
            self.assertIn(expected, ids)
        git = next(f for f in findings if f.template_id == "git-config-exposed")
        self.assertEqual(git.extracted["remote"], ["https://github.com/acme/app.git"])
        self.assertTrue(git.reasons and git.curl.startswith("curl"))

    def test_soft404_suppresses_false_positives(self):
        findings, eng, _ = self.scan(self.soft_url)
        ids = {f.template_id for f in findings}
        self.assertNotIn("git-config-exposed", ids)
        self.assertNotIn("env-file-exposed", ids)
        self.assertNotIn("phpinfo-exposed", ids)
        self.assertGreater(eng.discarded_soft404, 0)

    def test_scope_blocks(self):
        s = Scope(["*.example.com", "10.0.0.0/24"], ["admin.example.com"])
        self.assertTrue(s.allows_host("api.example.com"))
        self.assertFalse(s.allows_host("example.com"))
        self.assertFalse(s.allows_host("admin.example.com"))
        self.assertTrue(s.allows_host("10.0.0.7"))
        self.assertFalse(s.allows_host("evil.com"))
        with self.assertRaises(OutOfScope):
            s.check_url("file:///etc/passwd")

    def test_redirect_out_of_scope_blocked(self):
        client = HttpClient(Scope(["127.0.0.1"], []), rate=100)
        with self.assertRaises(OutOfScope):
            client.request("GET", self.vuln_url + "/evil-redirect", follow_redirects=True)

    def test_intrusive_filtered_by_default(self):
        ids = {t["id"] for t in filter_templates(self.templates)}
        self.assertNotIn("graphql-introspection", ids)
        ids2 = {t["id"] for t in filter_templates(self.templates, allow_intrusive=True)}
        self.assertIn("graphql-introspection", ids2)

    def test_reports(self):
        from cwehunt.report import write_all
        findings, _, client = self.scan(self.vuln_url)
        with tempfile.TemporaryDirectory() as d:
            paths = write_all(findings, d, ["json", "md", "html", "sarif"], {"requests": client.requests_sent})
            self.assertEqual(len(paths), 4)
            data = json.load(open([p for p in paths if p.endswith(".json")][0]))
            self.assertEqual(len(data["findings"]), len(findings))


if __name__ == "__main__":
    unittest.main()
