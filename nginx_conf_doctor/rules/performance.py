"""Правила производительности."""
from __future__ import annotations

from ..findings import register
from ._util import Ctx, effective, flag, is_https, split_target


@register("gzip-disabled", "info", "performance", "Сжатие gzip не включено",
          "Без gzip текстовые ответы (HTML, CSS, JS, JSON) передаются без сжатия — в 3–10 раз "
          "больше трафика и медленнее загрузка.",
          "Добавьте в http: `gzip on; gzip_types text/css application/javascript application/json;`.")
def gzip_disabled(ctx: Ctx):
    if not ctx.full:
        return
    for http in ctx.http_blocks():
        g = http.first("gzip")
        if g is None or not flag(g):
            yield (g or http), "gzip не включён в блоке http"
        elif not http.children("gzip_types"):
            yield g, "gzip on без gzip_types — сжимается только text/html"


@register("worker-processes-fixed", "info", "performance", "Фиксированное число воркеров",
          "worker_processes задан числом. На сервере с другим количеством ядер nginx будет "
          "использовать CPU неэффективно.",
          "Используйте `worker_processes auto;`.",
          bad="worker_processes 1;", good="worker_processes auto;")
def worker_processes_fixed(ctx: Ctx):
    for d in ctx.all("worker_processes"):
        if d.args and d.args[0].isdigit():
            yield d, f"worker_processes {d.args[0]} — лучше auto (по числу ядер)"


@register("worker-connections-low", "info", "performance", "Мало worker_connections",
          "Меньше 1024 соединений на воркер — при наплыве посетителей и keep-alive nginx начнёт "
          "отказывать («worker_connections are not enough»).",
          "Поднимите до 1024–4096 и проверьте worker_rlimit_nofile.",
          bad="worker_connections 256;", good="worker_connections 2048;")
def worker_connections_low(ctx: Ctx):
    for d in ctx.all("worker_connections"):
        if d.args and d.args[0].isdigit() and int(d.args[0]) < 1024:
            yield d, f"worker_connections {d.args[0]} — маловато для продакшена"


def _used_upstreams(ctx: Ctx):
    ups = {d.args[0]: d for d in ctx.all("upstream") if d.args and d.context == "http"}
    for d in ctx.all("proxy_pass"):
        if not d.args or "$" in d.args[0]:
            continue
        scheme, host, _ = split_target(d.args[0])
        if scheme.lower().startswith("http") and host in ups:
            yield d, ups[host]


@register("upstream-no-keepalive", "info", "performance", "Нет keepalive к бэкенду",
          "Без keepalive nginx открывает новое TCP-соединение (а с HTTPS — и TLS-рукопожатие) "
          "к бэкенду на каждый запрос.",
          "Добавьте в upstream `keepalive 32;`, а в location — `proxy_http_version 1.1;` и "
          "`proxy_set_header Connection \"\";`.")
def upstream_no_keepalive(ctx: Ctx):
    reported = set()
    for d, up in _used_upstreams(ctx):
        if not up.children("keepalive") and id(up) not in reported:
            reported.add(id(up))
            yield up, f"upstream '{up.args[0]}' без keepalive — новое соединение на каждый запрос"


@register("upstream-keepalive-http10", "warning", "performance", "keepalive не работает: HTTP/1.0",
          "В upstream включён keepalive, но proxy_http_version не 1.1 и/или заголовок Connection "
          "не очищен. По умолчанию nginx ходит к бэкенду по HTTP/1.0 с «Connection: close», и "
          "соединения не переиспользуются.",
          "В location добавьте `proxy_http_version 1.1;` и `proxy_set_header Connection \"\";`.")
def upstream_keepalive_http10(ctx: Ctx):
    for d, up in _used_upstreams(ctx):
        if not up.children("keepalive") or d.parent is None:
            continue
        ver, _ = effective(d.parent, "proxy_http_version")
        conn = [h for h in effective(d.parent, "proxy_set_header")[0]
                if h.args and h.args[0].lower() == "connection"]
        problems = []
        if not ver or ver[0].args[:1] != ["1.1"]:
            problems.append("proxy_http_version не 1.1")
        if not conn:
            problems.append("не очищен заголовок Connection")
        if problems:
            yield d, f"keepalive к '{up.args[0]}' не работает: " + ", ".join(problems)


@register("ssl-session-cache-missing", "info", "performance", "Нет кэша TLS-сессий",
          "Без ssl_session_cache каждое повторное подключение клиента требует полного "
          "TLS-рукопожатия — лишняя нагрузка на CPU и задержка.",
          "Добавьте в http: `ssl_session_cache shared:SSL:10m; ssl_session_timeout 1d;`.")
def ssl_session_cache_missing(ctx: Ctx):
    if not ctx.full:
        return
    for http in ctx.http_blocks():
        https = [s for s in http.children("server") if is_https(s)]
        if not https:
            continue
        if http.first("ssl_session_cache") is None and not all(
                s.first("ssl_session_cache") for s in https):
            yield http, "HTTPS-серверы есть, а ssl_session_cache не задан"
