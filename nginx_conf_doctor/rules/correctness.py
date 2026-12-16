"""Правила корректности: наследование, if, зоны лимитов, форматы логов."""
from __future__ import annotations

import re
from typing import Dict, List, Set

from ..findings import register
from ..parser import Directive
from ._util import Ctx, header_map

INHERIT_BLOCKS = ("http", "server", "location", "if")


def _nearest_with(node: Directive, name: str) -> "tuple[List[Directive], Directive | None]":
    cur = node.parent
    while cur is not None:
        found = cur.children(name)
        if found:
            return found, cur
        cur = cur.parent
    return [], None


def _inheritance(ctx: Ctx, name: str, label: str):
    for block in ctx.tree.walk():
        if block.name not in INHERIT_BLOCKS or not block.is_block:
            continue
        own = block.children(name)
        if not own:
            continue
        parent_hdrs, where = _nearest_with(block, name)
        if not parent_hdrs or where is None:
            continue
        own_names = set(header_map(own))
        lost = [h.args[0] for h in parent_hdrs if h.args and h.args[0].lower() not in own_names]
        if lost:
            uniq = list(dict.fromkeys(lost))
            where_txt = "http" if where.virtual else f"{where.name} (строка {where.line})"
            yield own[0], (f"{name} в этом блоке отменяет наследование {label} из {where_txt}: "
                           f"потеряются {', '.join(uniq[:5])}" + (" …" if len(uniq) > 5 else ""))


@register("add-header-inheritance", "warning", "correctness", "add_header теряет заголовки уровнем выше",
          "Директивы add_header наследуются, только если на текущем уровне нет ни одной своей. "
          "Добавив один заголовок в location, вы молча теряете HSTS и прочие заголовки из server.",
          "Повторите нужные заголовки в блоке или вынесите их в файл и подключайте через include.",
          bad='server {\n    add_header Strict-Transport-Security "max-age=31536000" always;\n'
              '    location /api/ {\n        add_header Cache-Control no-store;\n    }\n}',
          good='server {\n    include snippets/security-headers.conf;\n    location /api/ {\n'
               '        include snippets/security-headers.conf;\n        add_header Cache-Control no-store;\n    }\n}')
def add_header_inheritance(ctx: Ctx):
    yield from _inheritance(ctx, "add_header", "заголовков")


@register("proxy-header-inheritance", "warning", "correctness",
          "proxy_set_header теряет заголовки уровнем выше",
          "proxy_set_header наследуется по тем же правилам, что add_header: одна своя директива "
          "в location отменяет все заданные в server/http (например, X-Forwarded-For).",
          "Повторите нужные proxy_set_header в блоке или используйте общий include.")
def proxy_header_inheritance(ctx: Ctx):
    yield from _inheritance(ctx, "proxy_set_header", "proxy_set_header")


_SAFE_IN_IF = {"return", "rewrite", "set", "break"}


@register("if-is-evil", "warning", "correctness", "Опасные директивы внутри if в location",
          "if в location создаёт неявный вложенный location, и директивы внутри работают не так, "
          "как ожидается (try_files не срабатывает, proxy_pass/add_header ведут себя странно). "
          "Безопасны только return, rewrite … last, set и break.",
          "Используйте map + переменную, try_files или отдельный location.",
          bad="location / {\n    if ($http_x_debug) {\n        add_header X-Debug on;\n    }\n}",
          good="map $http_x_debug $debug_header { default \"\"; ~. on; }\n"
               "add_header X-Debug $debug_header;")
def if_is_evil(ctx: Ctx):
    for d in ctx.all("if"):
        if d.context != "location":
            continue
        bad = [c.name for c in d.children() if c.name not in _SAFE_IN_IF]
        for c in d.children("rewrite"):
            if "last" not in c.args[2:] and not (len(c.args) > 1 and c.args[1].startswith("http")) \
                    and "permanent" not in c.args and "redirect" not in c.args:
                bad.append("rewrite без last")
        if bad:
            uniq = list(dict.fromkeys(bad))
            yield d, "внутри if в location: " + ", ".join(uniq) + " — поведение непредсказуемо"


_ZONE_RE = re.compile(r"zone=([^:\s]+)")


def _zones(ctx: Ctx, def_name: str) -> Dict[str, Directive]:
    zones: Dict[str, Directive] = {}
    for d in ctx.all(def_name):
        for a in d.args:
            m = _ZONE_RE.match(a)
            if m:
                zones[m.group(1)] = d
    return zones


@register("limit-zone-undefined", "error", "correctness", "Лимит ссылается на несуществующую зону",
          "limit_req/limit_conn указывает зону, которая не объявлена через limit_req_zone/"
          "limit_conn_zone. nginx не запустится («zero size shared memory zone»).",
          "Объявите зону в http или исправьте имя.",
          bad="limit_req zone=login burst=5;",
          good="limit_req_zone $binary_remote_addr zone=login:10m rate=5r/m;\n"
               "limit_req zone=login burst=5;")
def limit_zone_undefined(ctx: Ctx):
    if not ctx.full:
        return
    req = _zones(ctx, "limit_req_zone")
    conn = _zones(ctx, "limit_conn_zone")
    for d in ctx.all("limit_req"):
        for a in d.args:
            m = _ZONE_RE.match(a)
            if m and m.group(1) not in req:
                yield d, f"зона limit_req '{m.group(1)}' не объявлена"
    for d in ctx.all("limit_conn"):
        if d.args and d.args[0] not in conn:
            yield d, f"зона limit_conn '{d.args[0]}' не объявлена"


@register("limit-zone-unused", "info", "correctness", "Зона лимитов не используется",
          "Зона limit_req_zone/limit_conn_zone объявлена, но ни один limit_req/limit_conn на неё не "
          "ссылается — ограничение скорости фактически не работает.",
          "Добавьте limit_req/limit_conn в нужные location или удалите зону.")
def limit_zone_unused(ctx: Ctx):
    if not ctx.full:
        return
    used_req: Set[str] = set()
    for d in ctx.all("limit_req"):
        for a in d.args:
            m = _ZONE_RE.match(a)
            if m:
                used_req.add(m.group(1))
    used_conn = {d.args[0] for d in ctx.all("limit_conn") if d.args}
    for name, d in _zones(ctx, "limit_req_zone").items():
        if name not in used_req:
            yield d, f"зона '{name}' объявлена, но limit_req zone={name} нигде не используется"
    for name, d in _zones(ctx, "limit_conn_zone").items():
        if name not in used_conn:
            yield d, f"зона '{name}' объявлена, но limit_conn {name} нигде не используется"


@register("log-format-undefined", "error", "correctness", "Неизвестный формат лога",
          "access_log ссылается на log_format, который не объявлен. nginx не запустится "
          "(«unknown log format»).",
          "Объявите log_format с этим именем или используйте combined.",
          bad="access_log /var/log/nginx/a.log mian;",
          good="log_format main '$remote_addr …';\naccess_log /var/log/nginx/a.log main;")
def log_format_undefined(ctx: Ctx):
    if not ctx.full:
        return
    formats = {d.args[0] for d in ctx.all("log_format") if d.args}
    formats.add("combined")
    for d in ctx.all("access_log"):
        if d.context == "stream" or len(d.args) < 2 or d.args[0] == "off":
            continue
        fmt = d.args[1]
        if "=" in fmt:
            continue
        if fmt not in formats:
            yield d, f"формат лога '{fmt}' не объявлен через log_format"
