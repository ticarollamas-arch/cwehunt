"""Cliente HTTP só com urllib: rate limit global, escopo checado em cada redirect,
proxy (ex.: Burp) e leitura de corpo limitada."""
from __future__ import annotations

import shlex
import ssl
import threading
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field

from .scope import OutOfScope, Scope

MAX_BODY = 2 * 1024 * 1024  # 2 MB por resposta


class RateLimiter:
    """Token bucket thread-safe: no máximo `rate` requisições por segundo no total."""

    def __init__(self, rate: float):
        self.rate = max(rate, 0.1)
        self.tokens = self.rate
        self.last = time.monotonic()
        self.lock = threading.Lock()

    def wait(self) -> None:
        while True:
            with self.lock:
                now = time.monotonic()
                self.tokens = min(self.rate, self.tokens + (now - self.last) * self.rate)
                self.last = now
                if self.tokens >= 1:
                    self.tokens -= 1
                    return
                need = (1 - self.tokens) / self.rate
            time.sleep(need)


@dataclass
class Response:
    url: str
    status: int
    headers: dict[str, str]
    body: str
    elapsed: float
    raw_headers: str = ""
    request_method: str = "GET"
    request_headers: dict[str, str] = field(default_factory=dict)
    request_body: str | None = None
    error: str | None = None

    def part(self, name: str) -> str:
        name = (name or "body").lower()
        if name == "body":
            return self.body
        if name in ("header", "headers"):
            return self.raw_headers
        if name == "status":
            return str(self.status)
        if name == "all":
            return self.raw_headers + "\n\n" + self.body
        # parte = nome de um header específico
        return self.headers.get(name, "")

    def curl(self) -> str:
        cmd = ["curl", "-i", "-s", "-k", "-X", self.request_method]
        for k, v in self.request_headers.items():
            cmd += ["-H", f"{k}: {v}"]
        if self.request_body:
            cmd += ["--data-raw", self.request_body]
        cmd.append(self.url)
        return " ".join(shlex.quote(c) for c in cmd)


class _ScopedRedirect(urllib.request.HTTPRedirectHandler):
    def __init__(self, scope: Scope, follow: bool):
        self.scope, self.follow = scope, follow

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if not self.follow:
            return None  # devolve o 30x para os matchers verem o Location
        self.scope.check_url(newurl)  # redirect para fora do escopo é bloqueado
        return super().redirect_request(req, fp, code, msg, headers, newurl)


class HttpClient:
    def __init__(self, scope: Scope, rate: float = 5, timeout: float = 10,
                 proxy: str | None = None, insecure: bool = False,
                 user_agent: str = "cwehunt/2.0 (+bug bounty autorizado)",
                 extra_headers: dict[str, str] | None = None):
        self.scope = scope
        self.limiter = RateLimiter(rate)
        self.timeout = timeout
        self.proxy = proxy
        self.ua = user_agent
        self.extra_headers = extra_headers or {}
        self.ctx = ssl.create_default_context()
        if insecure:
            self.ctx.check_hostname = False
            self.ctx.verify_mode = ssl.CERT_NONE
        self.requests_sent = 0
        self._count_lock = threading.Lock()

    def _opener(self, follow: bool):
        handlers = [_ScopedRedirect(self.scope, follow), urllib.request.HTTPSHandler(context=self.ctx)]
        proxies = {"http": self.proxy, "https": self.proxy} if self.proxy else {}
        handlers.append(urllib.request.ProxyHandler(proxies))
        return urllib.request.build_opener(*handlers)

    def request(self, method: str, url: str, headers: dict[str, str] | None = None,
                body: str | None = None, follow_redirects: bool = False) -> Response:
        self.scope.check_url(url)
        hdrs = {"User-Agent": self.ua, "Accept": "*/*", **self.extra_headers, **(headers or {})}
        data = body.encode() if body is not None else None
        req = urllib.request.Request(url, data=data, method=method.upper(), headers=hdrs)
        self.limiter.wait()
        with self._count_lock:
            self.requests_sent += 1
        t0 = time.monotonic()
        try:
            resp = self._opener(follow_redirects).open(req, timeout=self.timeout)
        except urllib.error.HTTPError as e:  # 4xx/5xx/30x não seguido também são respostas
            resp = e
        except OutOfScope:
            raise
        except Exception as e:  # rede, TLS, timeout
            return Response(url, 0, {}, "", time.monotonic() - t0, "", method.upper(), hdrs, body,
                            error=f"{type(e).__name__}: {e}")
        try:
            raw = resp.read(MAX_BODY) if resp.fp else b""
        except Exception:
            raw = b""
        finally:
            try:
                resp.close()
            except Exception:
                pass
        headers_map: dict[str, str] = {}
        lines = [f"HTTP {resp.status}"]
        for k, v in resp.headers.items():
            lk = k.lower()
            headers_map[lk] = f"{headers_map[lk]}, {v}" if lk in headers_map else v
            lines.append(f"{k}: {v}")
        charset = resp.headers.get_content_charset() or "utf-8"
        text = raw.decode(charset, errors="replace")
        return Response(resp.geturl() if hasattr(resp, "geturl") else url, resp.status, headers_map,
                        text, time.monotonic() - t0, "\n".join(lines), method.upper(), hdrs, body)
