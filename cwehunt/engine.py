"""Engine: roda (alvo × template) em paralelo, com anti soft-404, deduplicação
e parada limpa (Ctrl+C)."""
from __future__ import annotations

import hashlib
import re
import secrets
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import asdict, dataclass, field
from urllib.parse import urlsplit

from .http import HttpClient, Response
from .matchers import run_extractor, run_matcher
from .scope import OutOfScope


@dataclass
class Finding:
    template_id: str
    name: str
    severity: str
    cwe: str
    target: str
    matched_at: str
    status: int
    reasons: list[str]
    evidence: str
    extracted: dict[str, list[str]]
    curl: str
    description: str = ""
    remediation: str = ""
    references: list[str] = field(default_factory=list)
    tags: list[str] = field(default_factory=list)
    timestamp: str = ""

    def to_dict(self):
        return asdict(self)


def _norm(body: str, token: str = "") -> str:
    if token:
        body = body.replace(token, "")
    body = re.sub(r"\d+", "0", body)
    return hashlib.sha1(re.sub(r"\s+", " ", body).encode(errors="ignore")).hexdigest()


class Engine:
    def __init__(self, client: HttpClient, templates: list[dict], concurrency: int = 10,
                 on_finding=None, on_progress=None, on_log=None):
        self.client = client
        self.templates = templates
        self.concurrency = max(1, concurrency)
        self.on_finding = on_finding or (lambda f: None)
        self.on_progress = on_progress or (lambda done, total: None)
        self.on_log = on_log or (lambda msg: None)
        self.stop = threading.Event()
        self._baselines: dict[str, list[tuple[int, int, str]]] = {}
        self._bl_lock = threading.Lock()
        self._seen: set[tuple] = set()
        self._seen_lock = threading.Lock()
        self.discarded_soft404 = 0

    # ---------- variáveis ----------
    @staticmethod
    def variables(target: str) -> dict[str, str]:
        p = urlsplit(target)
        root = f"{p.scheme}://{p.netloc}"
        return {
            "BaseURL": target.rstrip("/"),
            "RootURL": root,
            "Hostname": p.netloc,
            "Host": p.hostname or "",
            "Scheme": p.scheme,
            "randstr": secrets.token_hex(6),
        }

    @staticmethod
    def render(s: str, vars_: dict[str, str]) -> str:
        return re.sub(r"\{\{\s*(\w+)\s*\}\}", lambda m: vars_.get(m.group(1), m.group(0)), s)

    @staticmethod
    def _join_evidence(results) -> str:
        pieces: list[str] = []
        for _, _, ev in results:
            for p in (ev.split(" | ") if ev else []):
                p = p.strip()
                if p and not any(p in q for q in pieces):
                    pieces = [q for q in pieces if q not in p] + [p]
        return "\n---\n".join(pieces)[:800]

    def _render_matcher(self, m: dict, vars_: dict[str, str]) -> dict:
        m = dict(m)
        for k in ("words", "regex"):
            if k in m:
                m[k] = [self.render(x, vars_) for x in m[k]]
        return m

    # ---------- anti soft-404 ----------
    def baseline(self, target: str) -> list[tuple[int, int, str]]:
        root = self.variables(target)["RootURL"]
        with self._bl_lock:
            if root in self._baselines:
                return self._baselines[root]
        fps = []
        for suffix in ("", ".php", "/"):
            tok = "cwehunt" + secrets.token_hex(8)
            r = self.client.request("GET", f"{root}/{tok}{suffix}")
            if r.error is None:
                fps.append((r.status, len(r.body.replace(tok, "")), _norm(r.body, tok)))
        with self._bl_lock:
            self._baselines[root] = fps
        return fps

    def looks_like_soft404(self, target: str, r: Response, path_tpl: str) -> bool:
        if r.status >= 400:
            return False
        for st, ln, h in self.baseline(target):
            if st != r.status:
                continue
            path = urlsplit(r.url).path
            body = r.body.replace(path, "").replace(path.lstrip("/"), "")
            if _norm(body) == h:
                return True
            if ln and abs(len(body) - ln) / max(ln, 1) < 0.03:
                return True
        return False

    # ---------- execução ----------
    def run_template(self, target: str, t: dict) -> list[Finding]:
        info = t["info"]
        found: list[Finding] = []
        for rq in t["requests"]:
            vars_ = self.variables(target)
            method = rq.get("method", "GET")
            headers = {k: self.render(v, vars_) for k, v in (rq.get("headers") or {}).items()}
            body = self.render(rq["body"], vars_) if rq.get("body") else None
            for path_tpl in rq["path"]:
                if self.stop.is_set():
                    return found
                url = self.render(path_tpl, vars_)
                try:
                    r = self.client.request(method, url, headers, body,
                                            follow_redirects=rq.get("redirects", False))
                except OutOfScope as e:
                    self.on_log(f"bloqueado pelo escopo: {e}")
                    continue
                if r.error:
                    continue
                results = [run_matcher(self._render_matcher(m, vars_), r) for m in rq["matchers"]]
                cond = rq.get("matchers-condition", "or")
                ok = all(x[0] for x in results) if cond == "and" else any(x[0] for x in results)
                if not ok:
                    continue
                is_root = path_tpl.strip() in ("{{BaseURL}}", "{{BaseURL}}/", "{{RootURL}}", "{{RootURL}}/")
                if rq.get("soft404-check", not is_root) and self.looks_like_soft404(target, r, path_tpl):
                    self.discarded_soft404 += 1
                    self.on_log(f"descartado (soft-404): {t['id']} em {url}")
                    continue
                extracted = {}
                for e in rq.get("extractors", []):
                    vals = run_extractor(e, r)
                    if vals:
                        extracted[e.get("name", e.get("type", "valor"))] = vals
                key = (t["id"], urlsplit(r.url).netloc, urlsplit(url).path if not is_root else "")
                with self._seen_lock:
                    if key in self._seen:
                        continue
                    self._seen.add(key)
                f = Finding(
                    template_id=t["id"], name=info["name"], severity=info["severity"],
                    cwe=info.get("cwe", ""), target=target, matched_at=url, status=r.status,
                    reasons=[x[1] for x in results if x[0] and x[1]],
                    evidence=self._join_evidence(results),
                    extracted=extracted, curl=r.curl(), description=info.get("description", ""),
                    remediation=info.get("remediation", ""), references=info.get("references", []),
                    tags=info.get("tags", []), timestamp=time.strftime("%Y-%m-%dT%H:%M:%S%z"),
                )
                found.append(f)
                self.on_finding(f)
                if rq.get("stop-at-first-match", True):
                    return found
        return found

    def run(self, targets: list[str]) -> list[Finding]:
        jobs = [(tg, t) for tg in targets for t in self.templates]
        total, done, findings = len(jobs), 0, []
        with ThreadPoolExecutor(max_workers=self.concurrency) as pool:
            futs = [pool.submit(self.run_template, tg, t) for tg, t in jobs]
            try:
                for fut in as_completed(futs):
                    try:
                        findings += fut.result()
                    except Exception as e:  # um template quebrado não derruba o scan
                        self.on_log(f"erro: {type(e).__name__}: {e}")
                    done += 1
                    self.on_progress(done, total)
            except KeyboardInterrupt:
                self.stop.set()
                for f in futs:
                    f.cancel()
                self.on_log("interrompido pelo usuário — salvando o que já foi encontrado")
        order = {s: i for i, s in enumerate(["critical", "high", "medium", "low", "info"])}
        findings.sort(key=lambda f: (order.get(f.severity, 9), f.target, f.template_id))
        return findings
