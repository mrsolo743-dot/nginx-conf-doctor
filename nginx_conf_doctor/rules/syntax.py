"""Синтаксис и структура конфигурации."""
from __future__ import annotations

import difflib
from collections import defaultdict
from typing import Dict, List

from ..findings import register
from ..knowledge import CONTEXTS, DEPRECATED, KNOWN, NON_REPEATABLE
from ._util import Ctx

# Находки этих правил порождает сам парсер — функция проверки не нужна.
register("syntax-error", "error", "syntax", "Синтаксическая ошибка",
         "Конфиг не разбирается: незакрытая кавычка или блок, лишняя '}' или пропущенная ';'. "
         "nginx с таким конфигом не запустится.",
         "Исправьте синтаксис в указанной строке и проверьте `nginx -t`.",
         bad="server {\n    listen 80\n}", good="server {\n    listen 80;\n}")(None)
register("include-not-found", "error", "syntax", "Файл include не найден",
         "Директива include без масок ссылается на несуществующий файл — nginx не запустится.",
         "Проверьте путь (относительные пути считаются от папки главного конфига или --prefix).",
         bad="include conf.d/sitee.conf;", good="include conf.d/*.conf;")(None)
register("include-cycle", "error", "syntax", "Циклический include",
         "Файл прямо или косвенно подключает сам себя.",
         "Уберите взаимные include.")(None)

# Внутри этих блоков «директивы» — это данные (MIME-типы, ключи map и т. п.).
DATA_BLOCKS = {"types", "map", "geo", "split_clients", "charset_map", "match", "upstream_conf",
               "js_set", "perl", "if_data"}


@register("unknown-directive", "warning", "syntax", "Неизвестная директива",
          "Директива не входит в официальные модули nginx. Чаще всего это опечатка — nginx "
          "откажется запускаться с ошибкой «unknown directive». Если это директива стороннего "
          "модуля, добавьте её в extra_directives в конфиге проверки.",
          "Исправьте опечатку или добавьте имя в extra_directives.",
          bad="server_token off;", good="server_tokens off;")
def unknown_directive(ctx: Ctx):
    extra = set(ctx.opt("extra_directives", []))  # type: ignore[arg-type]
    for d in ctx.tree.walk():
        if d.virtual or d.parent is None:
            continue
        if d.parent.name in DATA_BLOCKS or (d.parent.name == "server" and d.context == "upstream"):
            continue
        if d.context == "upstream":
            continue
        name = d.name
        if name in KNOWN or name in extra or name in DEPRECATED or name.startswith(("more_", "lua_",
                                                                                    "content_by_",
                                                                                    "access_by_",
                                                                                    "set_by_",
                                                                                    "rewrite_by_",
                                                                                    "header_filter_by_",
                                                                                    "body_filter_by_",
                                                                                    "log_by_",
                                                                                    "init_by_",
                                                                                    "brotli",
                                                                                    "pagespeed",
                                                                                    "modsecurity")):
            continue
        sugg = difflib.get_close_matches(name, KNOWN, n=1, cutoff=0.8)
        if sugg:
            yield d, f"неизвестная директива '{name}' — возможно, имелось в виду '{sugg[0]}'"
        else:
            yield d, f"неизвестная директива '{name}' (сторонний модуль или опечатка)"


@register("directive-context", "error", "syntax", "Директива в недопустимом контексте",
          "Директива стоит в блоке, где nginx её не принимает (например, listen вне server или "
          "location вне server). nginx не запустится: «directive is not allowed here».",
          "Перенесите директиву в правильный блок.",
          bad="http {\n    listen 80;\n}", good="http {\n    server {\n        listen 80;\n    }\n}")
def directive_context(ctx: Ctx):
    for d in ctx.tree.walk():
        allowed = CONTEXTS.get(d.name)
        if not allowed or d.virtual:
            continue
        c = d.context
        if d.name == "server" and c == "upstream":
            continue
        if c not in allowed:
            where = ", ".join(sorted(allowed))
            yield d, f"директива '{d.name}' недопустима в контексте '{c}' (допустимо: {where})"


@register("duplicate-directive", "error", "syntax", "Повтор директивы в блоке",
          "Директива, которую нельзя повторять, задана в одном блоке дважды. nginx не запустится "
          "(«directive is duplicate»).",
          "Оставьте одно значение.",
          bad="location / {\n    root /a;\n    root /b;\n}", good="location / {\n    root /a;\n}")
def duplicate_directive(ctx: Ctx):
    blocks = [ctx.tree.root] + [d for d in ctx.tree.walk() if d.is_block]
    for b in blocks:
        seen: Dict[str, int] = {}
        for d in b.children():
            if d.name not in NON_REPEATABLE:
                continue
            if d.name in seen:
                yield d, f"'{d.name}' уже задана в этом блоке (строка {seen[d.name]})"
            else:
                seen[d.name] = d.line


@register("deprecated-directive", "warning", "syntax", "Устаревшая директива",
          "Директива удалена или объявлена устаревшей в современных версиях nginx.",
          "Замените на современный аналог из подсказки.",
          bad="ssl on;", good="listen 443 ssl;")
def deprecated_directive(ctx: Ctx):
    for d in ctx.tree.walk():
        if d.name in DEPRECATED and d.context != "stream":
            if d.name == "ssl" and d.context in ("mail",):
                continue
            yield d, f"'{d.name}': {DEPRECATED[d.name]}"
        if d.name == "listen" and "spdy" in d.args:
            yield d, "параметр listen 'spdy' удалён — используйте HTTP/2"
