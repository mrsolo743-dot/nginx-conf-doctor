"""Правила безопасности."""
from __future__ import annotations

import re
from typing import List

from ..findings import register
from ..locmatch import find_location, parse_location
from ..parser import Directive
from ._util import Ctx, effective, flag, header_map, is_https, locations, rejects_handshake


@register("server-tokens", "warning", "security", "Версия nginx видна клиентам",
          "По умолчанию nginx пишет свою версию в заголовке Server и на страницах ошибок. "
          "Это упрощает подбор эксплойтов под конкретную версию.",
          "Добавьте `server_tokens off;` в блок http.",
          bad="http {\n    ...\n}", good="http {\n    server_tokens off;\n}")
def server_tokens(ctx: Ctx):
    for d in ctx.all("server_tokens"):
        if d.args and d.args[0] in ("on", "build"):
            yield d, f"server_tokens {d.args[0]} — версия nginx раскрывается в ответах"
    if ctx.full:
        for http in ctx.http_blocks():
            if not http.children("server_tokens"):
                yield http, "в блоке http не задано `server_tokens off;` — версия nginx видна клиентам"


@register("autoindex-on", "warning", "security", "Включён листинг каталогов",
          "autoindex on показывает список файлов каталога — можно найти бэкапы, дампы и "
          "служебные файлы, которые не предназначались для публикации.",
          "Отключите autoindex или ограничьте доступ (allow/deny, auth_basic).",
          bad="location /files/ {\n    autoindex on;\n}",
          good="location /files/ {\n    autoindex on;\n    allow 10.0.0.0/8;\n    deny all;\n}")
def autoindex_on(ctx: Ctx):
    for d in ctx.all("autoindex"):
        if flag(d):
            node = d.parent
            protected = node is not None and (
                any(flag(x, "all") for x in effective(node, "deny")[0])
                or any(a.args and a.args[0] != "off" for a in effective(node, "auth_basic")[0]))
            if not protected:
                yield d, "autoindex on без ограничения доступа — содержимое каталога видно всем"


@register("alias-traversal", "error", "security", "Path traversal через alias (off-by-slash)",
          "Префиксный location без завершающего слэша вместе с alias, оканчивающимся на '/', "
          "позволяет выйти на уровень выше: запрос /static../app.py превращается в "
          "/var/www/static/../app.py.",
          "Согласуйте слэши: `location /static/ { alias /var/www/static/; }`.",
          bad="location /static {\n    alias /var/www/static/;\n}",
          good="location /static/ {\n    alias /var/www/static/;\n}")
def alias_traversal(ctx: Ctx):
    for loc in locations(ctx.tree):
        spec = parse_location(loc)
        if spec.modifier not in ("", "^~") or spec.pattern.endswith("/"):
            continue
        for a in loc.children("alias"):
            if a.args and a.args[0].endswith("/"):
                yield a, (f"location {spec.pattern} без '/' на конце и alias {a.args[0]} с '/' — "
                          f"запрос {spec.pattern}../ выйдет за пределы каталога")


def _blocks_request(node: Directive) -> bool:
    if node.first("internal") is not None:
        return True
    for r in node.children("return"):
        if r.args and r.args[0] in ("403", "404", "444", "410"):
            return True
    if any(flag(x, "all") for x in node.children("deny")):
        return True
    if node.first("proxy_pass") or node.first("fastcgi_pass") or node.first("uwsgi_pass"):
        return True  # решает бэкенд
    return False


@register("dotfiles-exposed", "warning", "security", "Скрытые файлы (.git, .env) доступны",
          "Сервер раздаёт статику из root, и запрос /.git/config или /.env попадает в обычный "
          "location. Если в каталоге сайта лежит репозиторий или файл окружения, их можно скачать.",
          "Добавьте `location ~ /\\.(?!well-known) { deny all; }`.",
          bad="server {\n    root /var/www/site;\n    location / { try_files $uri =404; }\n}",
          good="server {\n    root /var/www/site;\n    location ~ /\\.(?!well-known) { deny all; }\n}")
def dotfiles_exposed(ctx: Ctx):
    for server in ctx.servers():
        roots, _ = effective(server, "root")
        if not roots:
            continue
        if server.first("return") is not None:
            continue
        exposed: List[str] = []
        for probe in ("/.git/config", "/.env"):
            trace: List[str] = []
            m = find_location(server, probe, trace)
            node = m.location or server
            if not _blocks_request(node):
                exposed.append(probe)
        if exposed:
            yield server, ("запросы " + ", ".join(exposed) + " обслуживаются как статика из root — "
                           "нет location, запрещающего скрытые файлы")


@register("allow-deny-order", "warning", "security", "Недостижимые allow/deny",
          "Правила allow/deny проверяются по порядку до первого совпадения. Всё, что стоит после "
          "`allow all` или `deny all`, никогда не сработает.",
          "Поставьте `allow all`/`deny all` последним правилом.",
          bad="allow all;\ndeny 1.2.3.4;", good="deny 1.2.3.4;\nallow all;")
def allow_deny_order(ctx: Ctx):
    blocks = [ctx.tree.root] + [d for d in ctx.tree.walk() if d.is_block]
    for b in blocks:
        catch_all = None
        for d in b.children():
            if d.name not in ("allow", "deny"):
                continue
            if catch_all is not None:
                yield d, (f"'{d.name} {' '.join(d.args)}' никогда не сработает: выше стоит "
                          f"'{catch_all.name} all' (строка {catch_all.line})")
                continue
            if d.args and d.args[0] == "all":
                catch_all = d


@register("client-max-body-unbounded", "warning", "security", "Размер тела запроса не ограничен",
          "client_max_body_size 0 отключает проверку размера тела запроса — можно забить диск или "
          "память загрузкой огромных файлов.",
          "Задайте разумный предел, например `client_max_body_size 50m;`.",
          bad="client_max_body_size 0;", good="client_max_body_size 50m;")
def client_max_body_unbounded(ctx: Ctx):
    for d in ctx.all("client_max_body_size"):
        if d.args and d.args[0] == "0":
            yield d, "client_max_body_size 0 — размер загрузки не ограничен"


_EXT_RE = re.compile(r"\\\.(\(?[\w|]+\)?)$")


@register("regex-location-unanchored", "warning", "security", "Regex location без якоря $",
          "Шаблон вида `\\.php` без `$` совпадает с /upload/shell.php.jpg — файл с двойным "
          "расширением уйдёт в обработчик (например, в PHP). Проверяются location с *_pass.",
          "Добавьте `$` в конец шаблона: `location ~ \\.php$`.",
          bad="location ~ \\.php {\n    fastcgi_pass php;\n}",
          good="location ~ \\.php$ {\n    fastcgi_pass php;\n}")
def regex_location_unanchored(ctx: Ctx):
    for loc in locations(ctx.tree):
        spec = parse_location(loc)
        handler = any(loc.first(n) is not None for n in
                      ("fastcgi_pass", "proxy_pass", "uwsgi_pass", "scgi_pass", "grpc_pass"))
        if spec.is_regex and handler and _EXT_RE.search(spec.pattern):
            yield loc, (f"шаблон '{spec.pattern}' не заканчивается на '$' — совпадёт и с "
                        f"файлами с двойным расширением")


@register("php-fastcgi-unsafe", "warning", "security", "PHP через FastCGI без проверки файла",
          "Без `try_files $uri =404` запрос /upload/avatar.jpg/x.php передаётся в PHP-FPM, и при "
          "cgi.fix_pathinfo=1 загруженная картинка может выполниться как PHP-скрипт.",
          "Добавьте `try_files $uri =404;` (или fastcgi_split_path_info с проверкой) в location.",
          bad="location ~ \\.php$ {\n    fastcgi_pass unix:/run/php-fpm.sock;\n}",
          good="location ~ \\.php$ {\n    try_files $uri =404;\n    fastcgi_pass unix:/run/php-fpm.sock;\n}")
def php_fastcgi_unsafe(ctx: Ctx):
    for loc in locations(ctx.tree):
        spec = parse_location(loc)
        if not spec.is_regex or "php" not in spec.pattern.lower():
            continue
        fp = loc.first("fastcgi_pass")
        if fp is None:
            continue
        safe = any("=404" in t.args for t in loc.children("try_files")) \
            or loc.first("fastcgi_split_path_info") is not None \
            or any(i.name == "if" for i in loc.children())
        if not safe:
            yield fp, "fastcgi_pass без `try_files $uri =404` — PHP-FPM получит несуществующие пути"


@register("missing-security-headers", "info", "security", "Нет защитных заголовков",
          "HTTPS-сервер не отправляет X-Content-Type-Options и защиту от встраивания во фрейм "
          "(X-Frame-Options или CSP frame-ancestors). Это базовая защита от MIME-sniffing и "
          "clickjacking.",
          "Добавьте `add_header X-Content-Type-Options nosniff always;` и "
          "`add_header X-Frame-Options DENY always;`.")
def missing_security_headers(ctx: Ctx):
    for server in ctx.servers():
        if not is_https(server) or rejects_handshake(server):
            continue
        hdrs, _ = effective(server, "add_header")
        hm = header_map(hdrs)
        missing = []
        if "x-content-type-options" not in hm:
            missing.append("X-Content-Type-Options")
        csp = hm.get("content-security-policy")
        has_frame = "x-frame-options" in hm or (
            csp is not None and "frame-ancestors" in " ".join(csp.args[1:]))
        if not has_frame:
            missing.append("X-Frame-Options/CSP frame-ancestors")
        if missing:
            yield server, "нет заголовков: " + ", ".join(missing)


@register("stub-status-public", "warning", "security", "Статистика nginx открыта всем",
          "stub_status (или api) без allow/deny показывает число соединений и запросов любому "
          "посетителю — полезная разведка для атакующего.",
          "Ограничьте доступ: `allow 127.0.0.1; deny all;`.",
          bad="location /status {\n    stub_status;\n}",
          good="location /status {\n    stub_status;\n    allow 127.0.0.1;\n    deny all;\n}")
def stub_status_public(ctx: Ctx):
    for d in ctx.tree.walk():
        if d.name not in ("stub_status", "api", "status") or d.context != "location":
            continue
        node = d.parent
        assert node is not None
        denies, _ = effective(node, "deny")
        if not any(flag(x, "all") for x in denies) and not effective(node, "auth_basic")[0]:
            yield d, f"'{d.name}' доступна без ограничений по IP или паролю"
