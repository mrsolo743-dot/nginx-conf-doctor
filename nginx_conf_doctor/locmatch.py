"""Симулятор выбора server и location для URL — по алгоритму nginx.

Порядок выбора location (ngx_http_core_find_location):
1. точное совпадение ``location = /path`` — сразу победа;
2. самый длинный префикс (обычный или ``^~``); затем поиск во вложенных location;
3. если у префикса нет ``^~`` — regex-location (``~``, ``~*``) по порядку в файле,
   первый совпавший побеждает;
4. иначе — самый длинный префикс.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple
from urllib.parse import unquote, urlsplit

from .parser import ConfigTree, Directive, effective

MODIFIERS = ("=", "^~", "~*", "~")


@dataclass
class LocSpec:
    modifier: str  # "" | "=" | "^~" | "~" | "~*" | "@"
    pattern: str

    @property
    def is_regex(self) -> bool:
        return self.modifier in ("~", "~*")

    def label(self) -> str:
        return f"{self.modifier} {self.pattern}".strip()


def parse_location(d: Directive) -> LocSpec:
    args = d.args
    if not args:
        return LocSpec("", "")
    if len(args) >= 2 and args[0] in MODIFIERS:
        return LocSpec(args[0], args[1])
    a = args[0]
    if a.startswith("@"):
        return LocSpec("@", a)
    for m in MODIFIERS:  # слитная форма: location =/x, location ~*\.png
        if a.startswith(m) and len(a) > len(m):
            return LocSpec(m, a[len(m):])
    return LocSpec("", a)


_PCRE_NAMED = re.compile(r"\(\?<([A-Za-z_][A-Za-z0-9_]*)>")
_PCRE_NAMED2 = re.compile(r"\(\?'([A-Za-z_][A-Za-z0-9_]*)'")


def compile_regex(pattern: str, icase: bool) -> Tuple[Optional["re.Pattern[str]"], Optional[str]]:
    """PCRE → Python re. Возвращает (regex, ошибка)."""
    py = _PCRE_NAMED.sub(r"(?P<\1>", pattern)
    py = _PCRE_NAMED2.sub(r"(?P<\1>", py)
    try:
        return re.compile(py, re.I if icase else 0), None
    except re.error as exc:
        return None, str(exc)


def normalize_uri(uri: str, merge_slashes: bool = True) -> str:
    uri = unquote(uri.split("?", 1)[0].split("#", 1)[0]) or "/"
    if not uri.startswith("/"):
        uri = "/" + uri
    if merge_slashes:
        uri = re.sub(r"/{2,}", "/", uri)
    # схлопывание /./ и /../ как в nginx (ngx_http_parse_complex_uri)
    out: List[str] = []
    parts = uri.split("/")
    for i, p in enumerate(parts):
        if p == ".":
            if i == len(parts) - 1:
                out.append("")
            continue
        if p == "..":
            if len(out) > 1:
                out.pop()
            if i == len(parts) - 1:
                out.append("")
            continue
        out.append(p)
    res = "/".join(out)
    return res if res.startswith("/") else "/" + res


@dataclass
class LocMatch:
    location: Optional[Directive]
    kind: str  # exact | prefix | regex | none
    groups: Tuple[str, ...] = ()
    named: Dict[str, str] = field(default_factory=dict)


def _locations(block: Directive) -> List[Directive]:
    return [d for d in block.children("location")]


def find_location(block: Directive, uri: str, trace: List[str], depth: int = 0) -> LocMatch:
    pad = "  " * depth
    locs = _locations(block)
    exact = None
    best: Optional[Directive] = None
    best_spec: Optional[LocSpec] = None
    regexes: List[Tuple[Directive, LocSpec]] = []
    for loc in locs:
        spec = parse_location(loc)
        if spec.modifier == "=":
            if spec.pattern == uri and exact is None:
                exact = loc
        elif spec.modifier in ("", "^~"):
            if uri.startswith(spec.pattern):
                if best_spec is None or len(spec.pattern) > len(best_spec.pattern):
                    best, best_spec = loc, spec
        elif spec.is_regex:
            regexes.append((loc, spec))
    if exact is not None:
        trace.append(f"{pad}точное совпадение: location = {uri} (строка {exact.line}) — поиск окончен")
        return LocMatch(exact, "exact")
    noregex = False
    result = LocMatch(None, "none")
    if best is not None and best_spec is not None:
        noregex = best_spec.modifier == "^~"
        trace.append(f"{pad}самый длинный префикс: location {best_spec.label()} (строка {best.line})"
                     + (" — ^~ отключает проверку regex" if noregex else ""))
        result = LocMatch(best, "prefix")
        if _locations(best):
            trace.append(f"{pad}  проверяю вложенные location")
            sub = find_location(best, uri, trace, depth + 2)
            if sub.kind in ("exact", "regex"):
                return sub
            if sub.kind == "prefix":
                result = sub
    else:
        trace.append(f"{pad}подходящих префиксных location нет")
    if not noregex:
        for loc, spec in regexes:
            rx, err = compile_regex(spec.pattern, spec.modifier == "~*")
            if rx is None:
                trace.append(f"{pad}regex location {spec.label()} (строка {loc.line}) пропущен: {err}")
                continue
            m = rx.search(uri)
            if m:
                trace.append(f"{pad}совпал regex: location {spec.label()} (строка {loc.line}) — первый по порядку")
                res = LocMatch(loc, "regex", m.groups(default=""), m.groupdict(default=""))
                if _locations(loc):
                    sub = find_location(loc, uri, trace, depth + 1)
                    if sub.location is not None:
                        return sub
                return res
            trace.append(f"{pad}regex location {spec.label()} (строка {loc.line}) не совпал")
    if result.location is None:
        trace.append(f"{pad}ни один location не подошёл — запрос обработает сам server")
    return result


# ---------------------------------------------------------------- listen / server_name
@dataclass
class Listen:
    addr: str
    port: int
    default: bool
    ssl: bool
    http2: bool
    quic: bool
    directive: Optional[Directive] = None

    def key(self) -> str:
        return f"{self.addr}:{self.port}"


def parse_listen(d: Directive) -> Listen:
    raw = d.args[0] if d.args else "80"
    flags = set(d.args[1:])
    addr, port = "*", 80
    if raw.startswith("unix:"):
        addr, port = raw, 0
    elif raw.startswith("["):
        host, _, rest = raw[1:].partition("]")
        addr = f"[{host}]"
        port = int(rest[1:]) if rest.startswith(":") and rest[1:].isdigit() else 80
    elif raw.isdigit():
        port = int(raw)
    elif ":" in raw:
        host, _, p = raw.rpartition(":")
        addr = host or "*"
        port = int(p) if p.isdigit() else 80
    else:
        addr = raw
    if addr == "0.0.0.0":
        addr = "*"  # [::] — отдельный сокет IPv6, не путать с *
    return Listen(addr, port, bool(flags & {"default_server", "default"}), "ssl" in flags,
                  "http2" in flags, "quic" in flags, d)


def server_listens(server: Directive) -> List[Listen]:
    ls = [parse_listen(d) for d in server.children("listen")]
    if not ls:
        ls = [Listen("*", 80, False, False, False, False, None)]
    return ls


def server_names(server: Directive) -> List[str]:
    names: List[str] = []
    for d in server.children("server_name"):
        names.extend(d.args)
    return names or [""]


def _name_rank(name: str, host: str) -> Optional[Tuple[int, int]]:
    """Ранг совпадения имени: меньше — приоритетнее; вторым ключом длина (больше — лучше)."""
    host = host.lower()
    n = name.lower()
    if n.startswith("~"):
        rx, _ = compile_regex(name[1:], True)
        return (3, 0) if rx is not None and rx.search(host) else None
    if n == host:
        return (0, -len(n))
    if n.startswith("."):
        if host == n[1:] or host.endswith(n):
            return (1, -len(n))
        return None
    if n.startswith("*."):
        return (1, -len(n)) if host.endswith(n[1:]) and len(host) > len(n) - 1 else None
    if n.endswith(".*"):
        return (2, -len(n)) if host.startswith(n[:-1]) else None
    return None


@dataclass
class ServerMatch:
    server: Optional[Directive]
    reason: str


def select_server(tree: ConfigTree, host: str, port: int) -> ServerMatch:
    servers = tree.servers()
    cands = [s for s in servers if any(l.port == port for l in server_listens(s))]
    if not cands:
        return ServerMatch(None, f"нет server, слушающих порт {port}")
    best: Optional[Tuple[Tuple[int, int], int, Directive, str]] = None
    for idx, s in enumerate(cands):
        for name in server_names(s):
            r = _name_rank(name, host)
            if r is None:
                continue
            # regex-имена — первое по порядку, поэтому idx вторичный ключ
            key = (r, idx)
            if best is None or key < (best[0], best[1]):
                best = (r, idx, s, name)
    if best is not None:
        kinds = {0: "точное имя", 1: "маска в начале", 2: "маска в конце", 3: "регулярное выражение"}
        return ServerMatch(best[2], f"server_name {best[3]} ({kinds[best[0][0]]})")
    for s in cands:
        if any(l.port == port and l.default for l in server_listens(s)):
            return ServerMatch(s, f"имя {host} не найдено — выбран default_server для порта {port}")
    return ServerMatch(cands[0], f"имя {host} не найдено — выбран первый server на порту {port} "
                                 f"(default_server не задан)")


# ---------------------------------------------------------------- итог для URL
@dataclass
class UrlResult:
    url: str
    host: str
    port: int
    uri: str
    server: Optional[Directive]
    server_reason: str
    location: Optional[Directive]
    kind: str
    trace: List[str]
    handler: str
    details: Dict[str, str]

    def to_dict(self) -> Dict[str, object]:
        def ref(d: Optional[Directive]) -> Optional[Dict[str, object]]:
            if d is None:
                return None
            return {"file": d.file, "line": d.line, "text": d.text()}
        return {
            "url": self.url, "host": self.host, "port": self.port, "uri": self.uri,
            "server": ref(self.server), "server_reason": self.server_reason,
            "location": ref(self.location), "match": self.kind,
            "handler": self.handler, "details": self.details, "trace": self.trace,
        }


def _subst(value: str, groups: Tuple[str, ...], named: Dict[str, str], uri: str) -> str:
    def rep(m: "re.Match[str]") -> str:
        key = m.group(1) or m.group(2)
        if key.isdigit():
            i = int(key)
            return groups[i - 1] if 0 < i <= len(groups) else ""
        if key in named:
            return named[key]
        if key == "uri":
            return uri
        return m.group(0)
    return re.sub(r"\$\{(\w+)\}|\$(\w+)", rep, value)


def match_url(tree: ConfigTree, url: str) -> UrlResult:
    if "://" not in url:
        url = "http://" + (url if not url.startswith("/") else "localhost" + url)
    parts = urlsplit(url)
    scheme = parts.scheme or "http"
    host = (parts.hostname or "localhost").lower()
    port = parts.port or (443 if scheme == "https" else 80)
    raw_path = parts.path or "/"
    trace: List[str] = []
    sm = select_server(tree, host, port)
    uri = normalize_uri(raw_path)
    if sm.server is None:
        return UrlResult(url, host, port, uri, None, sm.reason, None, "none", trace,
                         "нет обработчика", {})
    trace.append(f"server (строка {sm.server.line}): {sm.reason}")
    lm = find_location(sm.server, uri, trace)
    node = lm.location or sm.server
    details: Dict[str, str] = {}
    handler = "статика"
    ret = node.first("return")
    if ret is not None:
        handler = "return"
        details["return"] = _subst(" ".join(ret.args), lm.groups, lm.named, uri)
    pp = node.first("proxy_pass")
    if pp is not None and pp.args:
        handler = "proxy_pass"
        details["proxy_pass"] = pp.args[0]
        details["upstream_uri"] = _proxy_uri(pp.args[0], lm, uri)
    for name in ("fastcgi_pass", "uwsgi_pass", "grpc_pass", "scgi_pass"):
        d = node.first(name)
        if d is not None and d.args and handler == "статика":
            handler = name
            details[name] = d.args[0]
    if handler == "статика":
        alias = node.first("alias")
        if alias is not None and alias.args and lm.location is not None:
            spec = parse_location(lm.location)
            if spec.is_regex:
                details["file"] = _subst(alias.args[0], lm.groups, lm.named, uri)
            else:
                details["file"] = alias.args[0] + uri[len(spec.pattern):]
            details["via"] = f"alias (строка {alias.line})"
        else:
            roots, where = effective(node, "root")
            root = roots[0].args[0] if roots and roots[0].args else "html"
            details["file"] = root.rstrip("/") + uri
            details["via"] = (f"root (строка {roots[0].line})" if roots
                              else "root по умолчанию (html)")
        tf = node.first("try_files")
        if tf is not None:
            details["try_files"] = " ".join(tf.args)
    hdrs, _ = effective(node, "add_header")
    if hdrs:
        details["headers"] = "; ".join(" ".join(h.args[:2]) for h in hdrs)
    return UrlResult(url, host, port, uri, sm.server, sm.reason, lm.location, lm.kind, trace,
                     handler, details)


def _proxy_uri(target: str, lm: LocMatch, uri: str) -> str:
    """Какой URI уйдёт на бэкенд при proxy_pass."""
    m = re.match(r"^(\w+://[^/]+)(/.*)?$", target)
    if not m or "$" in target:
        return "(вычисляется во время запроса)"
    base, path = m.group(1), m.group(2)
    if path is None:
        return base + uri
    if lm.location is not None and lm.kind == "prefix":
        spec = parse_location(lm.location)
        return base + path + uri[len(spec.pattern):]
    return base + path
