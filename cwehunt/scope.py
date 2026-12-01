"""Trava de escopo: nenhuma requisição sai para host fora do escopo autorizado.

Formato do arquivo de escopo (uma regra por linha):
    example.com          host exato
    *.example.com        qualquer subdomínio (não inclui example.com)
    10.0.0.0/24          faixa de IP (CIDR)
    -admin.example.com   exclusão (vale mais que qualquer inclusão)
    # comentário
"""
from __future__ import annotations

import fnmatch
import ipaddress
from urllib.parse import urlsplit


class OutOfScope(Exception):
    pass


class Scope:
    def __init__(self, include: list[str], exclude: list[str]):
        self.include = [r.lower() for r in include]
        self.exclude = [r.lower() for r in exclude]
        if not self.include:
            raise ValueError("escopo vazio: defina ao menos um host autorizado")

    @classmethod
    def from_file(cls, path: str) -> "Scope":
        inc, exc = [], []
        with open(path, encoding="utf-8") as fh:
            for raw in fh:
                line = raw.split("#", 1)[0].strip()
                if not line:
                    continue
                (exc if line.startswith("-") else inc).append(line.lstrip("-").strip())
        return cls(inc, exc)

    @staticmethod
    def _match(host: str, rule: str) -> bool:
        if "/" in rule:
            try:
                return ipaddress.ip_address(host) in ipaddress.ip_network(rule, strict=False)
            except ValueError:
                return False
        if "*" in rule:
            return fnmatch.fnmatchcase(host, rule)
        return host == rule

    def allows_host(self, host: str) -> bool:
        host = (host or "").lower().strip("[]").rstrip(".")
        if not host:
            return False
        if any(self._match(host, r) for r in self.exclude):
            return False
        return any(self._match(host, r) for r in self.include)

    def check_url(self, url: str) -> None:
        parts = urlsplit(url)
        if parts.scheme not in ("http", "https"):
            raise OutOfScope(f"esquema não permitido: {parts.scheme!r}")
        if not self.allows_host(parts.hostname or ""):
            raise OutOfScope(f"fora do escopo: {parts.hostname}")
