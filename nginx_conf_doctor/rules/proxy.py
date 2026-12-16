"""Правила проксирования и upstream."""
from __future__ import annotations

import re

from ..findings import register
from ..locmatch import parse_location
from ._util import Ctx, effective, header_map, is_ip, split_target

PASS_DIRECTIVES = ("proxy_pass", "fastcgi_pass", "uwsgi_pass", "grpc_pass", "scgi_pass")
USER_VARS = re.compile(r"\$(arg_\w+|http_\w+|cookie_\w+|host|args|query_string|request_uri|uri)\b")


@register("proxy-pass-variable-no-resolver", "warning", "proxy", "proxy_pass с переменной без resolver",
          "Если в proxy_pass есть переменная, имя хоста разрешается во время запроса. Без "
          "директивы resolver nginx вернёт 502 «no resolver defined to resolve …».",
          "Добавьте `resolver 127.0.0.53 valid=30s;` (или адрес вашего DNS) либо используйте upstream.",
          bad="location / {\n    proxy_pass http://$backend_host;\n}",
          good="resolver 1.1.1.1 valid=30s;\nlocation / {\n    proxy_pass http://$backend_host;\n}")
def proxy_pass_variable_no_resolver(ctx: Ctx):
    ups = ctx.upstream_names()
    for d in ctx.tree.walk():
        if d.name not in PASS_DIRECTIVES or not d.args or "$" not in d.args[0]:
            continue
        scheme, host, _ = split_target(d.args[0])
        if scheme == "unix" or is_ip(host) or host in ups or host == "localhost":
            continue
        if d.parent is not None and effective(d.parent, "resolver")[0]:
            continue
        yield d, (f"{d.name} {d.args[0]} содержит переменную — имя хоста разрешается при запросе, "
                  f"а resolver не задан")


@register("proxy-host-header", "info", "proxy", "Host передаётся как $http_host",
          "$http_host — заголовок клиента «как есть»: он может отсутствовать или содержать порт и "
          "произвольное значение. $host нормализован и всегда заполнен (из server_name при пустом Host).",
          "Используйте `proxy_set_header Host $host;`.",
          bad="proxy_set_header Host $http_host;", good="proxy_set_header Host $host;")
def proxy_host_header(ctx: Ctx):
    for d in ctx.all("proxy_set_header"):
        if len(d.args) >= 2 and d.args[0].lower() == "host" and d.args[1] == "$http_host":
            yield d, "proxy_set_header Host $http_host — бэкенд получит непроверенный Host клиента"


@register("proxy-ssrf", "error", "proxy", "Адрес бэкенда из данных запроса (SSRF)",
          "Хост в proxy_pass берётся из параметров, заголовков или cookie запроса. Атакующий "
          "может направить nginx на внутренние сервисы (SSRF, open proxy).",
          "Выбирайте бэкенд через map с белым списком значений.",
          bad="proxy_pass http://$arg_target;",
          good='map $arg_target $backend {\n    default app;\n    "reports" reports;\n}\n'
               "proxy_pass http://$backend;")
def proxy_ssrf(ctx: Ctx):
    for d in ctx.tree.walk():
        if d.name not in PASS_DIRECTIVES or not d.args:
            continue
        _, host, _ = split_target(d.args[0])
        m = USER_VARS.search(host)
        if m:
            yield d, f"хост в {d.name} зависит от данных запроса (${m.group(1)}) — возможен SSRF"


@register("proxy-pass-uri-in-regex", "error", "proxy", "URI в proxy_pass внутри regex location",
          "В location с регулярным выражением, в именованном location, в if и limit_except "
          "proxy_pass не может содержать URI-часть. nginx не запустится: «proxy_pass cannot have "
          "URI part in location given by regular expression».",
          "Уберите путь из proxy_pass или используйте rewrite … break / переменную.",
          bad="location ~ ^/api/ {\n    proxy_pass http://app/v1/;\n}",
          good="location ~ ^/api/ {\n    proxy_pass http://app;\n}")
def proxy_pass_uri_in_regex(ctx: Ctx):
    for d in ctx.all("proxy_pass"):
        if not d.args or "$" in d.args[0] or d.parent is None:
            continue
        _, _, path = split_target(d.args[0])
        if not path:
            continue
        p = d.parent
        if p.name == "location":
            spec = parse_location(p)
            if spec.is_regex or spec.modifier == "@":
                yield d, (f"proxy_pass {d.args[0]} с URI в location {spec.label()} — "
                          f"nginx не примет такой конфиг")
        elif p.name in ("if", "limit_except"):
            yield d, f"proxy_pass {d.args[0]} с URI внутри '{p.name}' — nginx не примет такой конфиг"


@register("undefined-upstream", "error", "proxy", "Ссылка на несуществующий upstream",
          "proxy_pass ссылается на имя без точки, но upstream с таким именем не объявлен. nginx "
          "попробует разрешить его как DNS-имя при старте и, скорее всего, упадёт с «host not found "
          "in upstream».",
          "Объявите `upstream <имя> { server …; }` или исправьте опечатку.",
          bad="proxy_pass http://bakend;",
          good="upstream backend {\n    server 127.0.0.1:8080;\n}\nproxy_pass http://backend;")
def undefined_upstream(ctx: Ctx):
    if not ctx.full:
        return
    ups = ctx.upstream_names()
    for d in ctx.tree.walk():
        if d.name not in PASS_DIRECTIVES or not d.args or "$" in d.args[0]:
            continue
        scheme, host, _ = split_target(d.args[0])
        if scheme == "unix" or "." in host or is_ip(host) or host == "localhost" or host in ups:
            continue
        hint = ""
        import difflib
        close = difflib.get_close_matches(host, sorted(ups), n=1, cutoff=0.6)
        if close:
            hint = f" — возможно, имелось в виду '{close[0]}'"
        yield d, f"upstream '{host}' не объявлен{hint}"


@register("upstream-empty", "error", "proxy", "Пустой upstream",
          "В блоке upstream нет ни одной директивы server — nginx не запустится "
          "(«no servers are inside upstream»).",
          "Добавьте хотя бы один `server адрес:порт;`.")
def upstream_empty(ctx: Ctx):
    for d in ctx.all("upstream"):
        if d.is_block and not d.children("server") and not d.children("zone"):
            yield d, f"в upstream '{d.args[0] if d.args else ''}' нет серверов"


@register("proxy-missing-forwarded", "info", "proxy", "Бэкенд не узнает IP клиента",
          "proxy_pass без X-Forwarded-For/X-Real-IP: приложение увидит IP nginx вместо адреса "
          "клиента — ломаются логи, лимиты и геолокация.",
          "Добавьте `proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;` и "
          "`proxy_set_header X-Real-IP $remote_addr;`.")
def proxy_missing_forwarded(ctx: Ctx):
    for d in ctx.all("proxy_pass"):
        if d.parent is None:
            continue
        chain = [d.parent] + list(d.parent.ancestors())
        if any("proxy_params" in " ".join(i.args) for b in chain for i in b.children("include")):
            continue  # стандартный proxy_params дистрибутива задаёт эти заголовки
        hdrs, _ = effective(d.parent, "proxy_set_header")
        hm = header_map(hdrs)
        if "x-forwarded-for" not in hm and "x-real-ip" not in hm and "forwarded" not in hm:
            yield d, "proxy_pass без X-Forwarded-For / X-Real-IP — бэкенд не увидит IP клиента"
