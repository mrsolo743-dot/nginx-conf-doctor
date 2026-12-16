"""Правила TLS/HTTPS."""
from __future__ import annotations

import re
from collections import defaultdict
from typing import Dict, List, Set

from ..findings import register
from ..knowledge import WEAK_CIPHER_TOKENS, WEAK_PROTOCOLS
from ..locmatch import find_location, server_listens, server_names
from ..parser import Directive
from ._util import Ctx, effective, header_map, is_https, rejects_handshake


@register("ssl-weak-protocols", "error", "tls", "Устаревшие версии SSL/TLS",
          "SSLv2, SSLv3, TLS 1.0 и TLS 1.1 уязвимы (POODLE, BEAST) и отключены в браузерах. "
          "PCI DSS запрещает их использование.",
          "Оставьте `ssl_protocols TLSv1.2 TLSv1.3;`.",
          bad="ssl_protocols TLSv1 TLSv1.1 TLSv1.2;", good="ssl_protocols TLSv1.2 TLSv1.3;")
def ssl_weak_protocols(ctx: Ctx):
    for d in ctx.tree.walk():
        if d.name in ("ssl_protocols", "proxy_ssl_protocols", "grpc_ssl_protocols"):
            weak = [p for p in d.args if p in WEAK_PROTOCOLS]
            if weak:
                yield d, f"{d.name} включает устаревшие протоколы: {' '.join(weak)}"


_WEAK_WORDS = {"ALL", "LOW", "MEDIUM", "EXPORT", "COMPLEMENTOFALL", "eNULL", "aNULL", "NULL"}


def weak_ciphers(spec: str) -> List[str]:
    found: List[str] = []
    for tok in re.split(r"[:\s,]+", spec):
        if not tok or tok[0] in "!-":
            continue
        tok_clean = tok.lstrip("+")
        if tok_clean in _WEAK_WORDS:
            found.append(tok_clean)
            continue
        parts = re.split(r"[-+_]", tok_clean)
        for p in parts:
            if p in WEAK_CIPHER_TOKENS or p.startswith(("EXP", "RC4", "DES", "3DES")) or p == "CBC3":
                found.append(tok_clean)
                break
    return found


@register("ssl-weak-ciphers", "error", "tls", "Слабые шифры",
          "В ssl_ciphers разрешены шифры без аутентификации, с NULL-шифрованием или устаревшими "
          "алгоритмами (RC4, DES/3DES, MD5, EXPORT).",
          "Используйте набор Mozilla Intermediate или просто `HIGH:!aNULL:!MD5`.",
          bad="ssl_ciphers ALL:RC4-SHA;", good="ssl_ciphers HIGH:!aNULL:!MD5;")
def ssl_weak_ciphers(ctx: Ctx):
    for d in ctx.tree.walk():
        if d.name in ("ssl_ciphers", "proxy_ssl_ciphers") and d.args:
            weak = weak_ciphers(" ".join(d.args))
            if weak:
                uniq = list(dict.fromkeys(weak))
                yield d, f"{d.name} разрешает слабые шифры: {', '.join(uniq[:6])}"


@register("ssl-missing-certificate", "error", "tls", "HTTPS-сервер без сертификата",
          "Сервер слушает с параметром ssl, но ни в нём, ни в http не задан ssl_certificate. "
          "nginx не примет соединения (\"no ssl_certificate is defined\").",
          "Добавьте ssl_certificate и ssl_certificate_key или `ssl_reject_handshake on;`.",
          bad="server {\n    listen 443 ssl;\n}",
          good="server {\n    listen 443 ssl;\n    ssl_certificate /etc/ssl/site.crt;\n"
               "    ssl_certificate_key /etc/ssl/site.key;\n}")
def ssl_missing_certificate(ctx: Ctx):
    if ctx.tree.context == "server":
        return
    for server in ctx.servers():
        if not is_https(server) or rejects_handshake(server):
            continue
        cert, _ = effective(server, "ssl_certificate")
        key, _ = effective(server, "ssl_certificate_key")
        if not cert:
            yield server, "server слушает HTTPS, но ssl_certificate не задан"
        elif not key:
            yield server, "ssl_certificate задан, а ssl_certificate_key — нет"


def _sts(server_or_loc: Directive) -> List[Directive]:
    hdrs, _ = effective(server_or_loc, "add_header")
    return [h for h in hdrs if h.args and h.args[0].lower() == "strict-transport-security"]


@register("hsts-missing", "warning", "tls", "Нет HSTS",
          "Без заголовка Strict-Transport-Security браузер может открыть сайт по HTTP, и первый "
          "запрос можно перехватить (SSL stripping).",
          "Добавьте `add_header Strict-Transport-Security \"max-age=31536000\" always;`.",
          good='add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;')
def hsts_missing(ctx: Ctx):
    for server in ctx.servers():
        if not is_https(server) or rejects_handshake(server):
            continue
        if not _sts(server):
            yield server, "HTTPS-сервер не отправляет Strict-Transport-Security"


@register("hsts-short-max-age", "info", "tls", "Короткий max-age у HSTS",
          "Рекомендуемый max-age — не меньше 6 месяцев (15552000 секунд), иначе защита быстро "
          "истекает у редких посетителей.",
          "Увеличьте max-age до 31536000 (1 год).",
          bad='add_header Strict-Transport-Security "max-age=3600";',
          good='add_header Strict-Transport-Security "max-age=31536000" always;')
def hsts_short_max_age(ctx: Ctx):
    min_age = int(ctx.opt("hsts_min_age", 15552000))  # type: ignore[arg-type]
    for d in ctx.all("add_header"):
        if len(d.args) >= 2 and d.args[0].lower() == "strict-transport-security":
            m = re.search(r"max-age\s*=\s*\"?(\d+)", d.args[1], re.I)
            if m and int(m.group(1)) < min_age:
                yield d, f"HSTS max-age={m.group(1)} меньше рекомендуемых {min_age} секунд"


@register("hsts-no-always", "info", "tls", "HSTS без always",
          "Без параметра always nginx добавляет заголовок только к ответам 2xx/3xx — на страницах "
          "ошибок HSTS не отправится.",
          "Добавьте `always` в конец add_header.",
          bad='add_header Strict-Transport-Security "max-age=31536000";',
          good='add_header Strict-Transport-Security "max-age=31536000" always;')
def hsts_no_always(ctx: Ctx):
    for d in ctx.all("add_header"):
        if d.args and d.args[0].lower() == "strict-transport-security" and "always" not in d.args[2:]:
            yield d, "Strict-Transport-Security без 'always' не отправляется с ошибками 4xx/5xx"


def _redirects_to_https(server: Directive) -> bool:
    def is_redirect(node: Directive) -> bool:
        for r in node.children("return"):
            if r.args and (r.args[0] in ("301", "302", "307", "308") and len(r.args) > 1
                           and r.args[1].startswith("https://")):
                return True
            if r.args and r.args[0].startswith("https://"):
                return True
        for r in node.children("rewrite"):
            if len(r.args) >= 2 and r.args[1].startswith("https://"):
                return True
        for i in node.children("if"):
            if is_redirect(i):
                return True
        return False
    if is_redirect(server):
        return True
    m = find_location(server, "/", [])
    return m.location is not None and is_redirect(m.location)


@register("http-not-redirected", "info", "tls", "HTTP не перенаправляется на HTTPS",
          "У домена есть HTTPS-сервер, но HTTP-версия отдаёт контент сама, а не перенаправляет "
          "на HTTPS. Пользователи и поисковики могут остаться на незащищённой версии.",
          "В server на порту 80 оставьте `return 301 https://$host$request_uri;`.",
          good="server {\n    listen 80;\n    server_name example.com;\n"
               "    return 301 https://$host$request_uri;\n}")
def http_not_redirected(ctx: Ctx):
    https_names: Set[str] = set()
    plain: List[Directive] = []
    for s in ctx.servers():
        names = {n for n in server_names(s) if n not in ("", "_")}
        if is_https(s):
            https_names |= names
            if any(not l.ssl and not l.quic and l.port == 80 for l in server_listens(s)):
                plain.append(s)  # один server и для 80, и для 443
        else:
            plain.append(s)
    for s in plain:
        names = {n for n in server_names(s) if n not in ("", "_")} & https_names
        if not names:
            continue
        if not _redirects_to_https(s):
            yield s, (f"HTTP-версия {', '.join(sorted(names))} не перенаправляет на HTTPS")


@register("listen-http2-deprecated", "info", "tls", "Устаревший параметр listen … http2",
          "С nginx 1.25.1 параметр http2 у listen устарел: HTTP/2 включается директивой "
          "`http2 on;` внутри server.",
          "Замените `listen 443 ssl http2;` на `listen 443 ssl;` + `http2 on;`.",
          bad="listen 443 ssl http2;", good="listen 443 ssl;\nhttp2 on;")
def listen_http2_deprecated(ctx: Ctx):
    for d in ctx.all("listen"):
        if "http2" in d.args[1:]:
            yield d, "параметр listen 'http2' устарел (nginx ≥ 1.25.1) — используйте `http2 on;`"
