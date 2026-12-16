"""Правила маршрутизации: server, location, rewrite."""
from __future__ import annotations

from collections import defaultdict
from typing import Dict, List, Tuple

from ..findings import register
from ..locmatch import parse_location, server_listens, server_names
from ..parser import Directive
from ._util import Ctx


def _listen_groups(ctx: Ctx) -> Dict[str, List[Tuple[Directive, bool, Directive]]]:
    groups: Dict[str, List[Tuple[Directive, bool, Directive]]] = defaultdict(list)
    for s in ctx.servers():
        for l in server_listens(s):
            groups[l.key()].append((s, l.default, l.directive or s))
    return groups


@register("duplicate-server-name", "warning", "routing", "Конфликт server_name",
          "Два server слушают один адрес и порт с одинаковым server_name. nginx выдаст "
          "предупреждение «conflicting server name … ignored», и второй блок никогда не получит запросы.",
          "Объедините блоки или исправьте имя/порт.")
def duplicate_server_name(ctx: Ctx):
    seen: Dict[Tuple[str, str], Directive] = {}
    for s in ctx.servers():
        keys = {l.key() for l in server_listens(s)}
        sn = s.first("server_name") or s
        for name in server_names(s):
            if name in ("", "_"):
                continue
            for k in sorted(keys):
                key = (k, name.lower())
                if key in seen and seen[key] is not s:
                    yield sn, (f"server_name {name} на {k} уже объявлен (строка {seen[key].line}) — "
                               f"этот server не получит запросы")
                else:
                    seen.setdefault(key, s)


@register("duplicate-default-server", "error", "routing", "Два default_server на одном порту",
          "default_server можно указать только у одного server для пары адрес:порт — nginx не "
          "запустится («a duplicate default server»).",
          "Оставьте default_server у одного блока.")
def duplicate_default_server(ctx: Ctx):
    for key, items in _listen_groups(ctx).items():
        defaults = [(s, d) for s, is_def, d in items if is_def]
        for s, d in defaults[1:]:
            yield d, f"второй default_server для {key} (первый — строка {defaults[0][1].line})"


@register("no-default-server", "info", "routing", "Нет явного default_server",
          "На порту несколько server, но ни один не помечен default_server. Запросы с "
          "неизвестным Host (сканеры, обращение по IP) попадут в первый по порядку сайт — "
          "порядок зависит от include и легко меняется.",
          "Добавьте отдельный server с `listen 80 default_server; return 444;`.",
          good="server {\n    listen 80 default_server;\n    server_name _;\n    return 444;\n}")
def no_default_server(ctx: Ctx):
    if not ctx.full:
        return
    for key, items in _listen_groups(ctx).items():
        servers = {id(s): s for s, _, _ in items}
        if len(servers) >= 2 and not any(is_def for _, is_def, _ in items):
            first = items[0][0]
            yield first, (f"на {key} {len(servers)} server без default_server — запросы с чужим Host "
                          f"получит server в строке {first.line}")


@register("duplicate-location", "error", "routing", "Повтор location",
          "Два location с одинаковым шаблоном в одном блоке — nginx не запустится "
          "(«duplicate location»).",
          "Объедините содержимое блоков.")
def duplicate_location(ctx: Ctx):
    blocks = [d for d in ctx.tree.walk() if d.name in ("server", "location")]
    for b in blocks:
        seen: Dict[Tuple[str, str], Directive] = {}
        for loc in b.children("location"):
            spec = parse_location(loc)
            mod = "" if spec.modifier == "^~" else spec.modifier
            key = (mod, spec.pattern)
            if key in seen:
                yield loc, f"location {spec.label()} уже объявлен в строке {seen[key].line}"
            else:
                seen[key] = loc


_CATCH_ALL = ("^", "^(.*)$", "^/(.*)$", "^(.*)", "^/(.*)", ".*", "(.*)", "^.*$")


@register("rewrite-to-return", "info", "routing", "rewrite вместо return",
          "rewrite со «всё-совпадающим» шаблоном для редиректа выполняет лишний regex на каждый "
          "запрос и хуже читается. return делает то же самое проще.",
          "Замените на `return 301 https://$host$request_uri;`.",
          bad="rewrite ^(.*)$ https://example.com$1 permanent;",
          good="return 301 https://example.com$request_uri;")
def rewrite_to_return(ctx: Ctx):
    for d in ctx.all("rewrite"):
        if len(d.args) < 2:
            continue
        pattern, target = d.args[0], d.args[1]
        flags = d.args[2:]
        redirect = "permanent" in flags or "redirect" in flags or target.startswith(("http://", "https://"))
        if pattern in _CATCH_ALL and redirect:
            code = "302" if "redirect" in flags else "301"
            yield d, f"rewrite {pattern} … для редиректа — проще `return {code} …;`"


@register("root-in-location", "info", "routing", "root только внутри location",
          "root задан в нескольких location, а в server его нет. Запросы, не попавшие в эти location "
          "(например, error_page или новые пути), будут искать файлы в html по умолчанию.",
          "Задайте root на уровне server, а в location переопределяйте только при необходимости.")
def root_in_location(ctx: Ctx):
    for s in ctx.servers():
        if s.children("root"):
            continue
        if s.parent is not None and s.parent.children("root"):
            continue
        locs = [l for l in s.children("location") if l.children("root")]
        roots = {l.first("root").args[0] for l in locs if l.first("root").args}  # type: ignore[union-attr]
        if len(locs) >= 2 and len(roots) == 1:
            yield s, (f"root {next(iter(roots))} повторяется в {len(locs)} location, но не задан "
                      f"в server — вынесите его на уровень server")
