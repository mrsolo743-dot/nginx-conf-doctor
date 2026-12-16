"""Общие помощники для правил."""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Dict, Iterator, List, Optional, Set, Tuple

from ..locmatch import parse_listen, server_listens
from ..parser import ConfigTree, Directive, effective


@dataclass
class Ctx:
    tree: ConfigTree
    options: Dict[str, object] = field(default_factory=dict)

    @property
    def full(self) -> bool:
        """Есть ли весь конфиг (main) — тогда можно проверять «глобальные» вещи."""
        return self.tree.context == "main"

    def opt(self, name: str, default: object) -> object:
        return self.options.get(name, default)

    def servers(self) -> List[Directive]:
        return self.tree.servers()

    def http_blocks(self) -> List[Directive]:
        return [d for d in self.tree.walk() if d.name == "http"]

    def all(self, name: str) -> List[Directive]:
        return self.tree.find(name)

    def upstream_names(self) -> Set[str]:
        return {d.args[0] for d in self.tree.walk()
                if d.name == "upstream" and d.args and d.context in ("http", "main")}


def is_https(server: Directive) -> bool:
    if any(l.ssl or l.quic for l in server_listens(server)):
        return True
    ssl, _ = effective(server, "ssl")
    return bool(ssl and ssl[0].args and ssl[0].args[0] == "on")


def rejects_handshake(server: Directive) -> bool:
    d, _ = effective(server, "ssl_reject_handshake")
    return bool(d and d[0].args and d[0].args[0] == "on")


def header_map(headers: List[Directive]) -> Dict[str, Directive]:
    out: Dict[str, Directive] = {}
    for h in headers:
        if h.args:
            out.setdefault(h.args[0].lower(), h)
    return out


def flag(d: Optional[Directive], value: str = "on") -> bool:
    return bool(d is not None and d.args and d.args[0].lower() == value)


_URL_RE = re.compile(r"^(?P<scheme>[a-z]+://)?(?P<host>\[[^\]]*\]|[^/:]+)(?::(?P<port>[^/]+))?(?P<path>/.*)?$",
                     re.I)


_PATH_VARS = re.compile(r"\$\{?(request_uri|uri|document_uri|args|is_args|query_string)\b")


def split_target(target: str) -> Tuple[str, str, Optional[str]]:
    """http://host:port/path → (scheme, host, path)."""
    if target.startswith("unix:"):
        return "unix", target, None
    # http://app$request_uri — переменные пути, прилипшие к имени хоста, относятся к пути
    pm = _PATH_VARS.search(target)
    tail = None
    if pm and "/" not in target[target.find("://") + 3 if "://" in target else 0:pm.start()]:
        tail, target = target[pm.start():], target[:pm.start()]
    m = _URL_RE.match(target)
    if not m:
        return "", target, tail
    path = m.group("path")
    if tail:
        path = (path or "") + tail
    return (m.group("scheme") or ""), m.group("host"), path


def is_ip(host: str) -> bool:
    return bool(re.match(r"^\d{1,3}(\.\d{1,3}){3}$", host)) or host.startswith("[")


def locations(tree: ConfigTree) -> Iterator[Directive]:
    for d in tree.walk():
        if d.name == "location":
            yield d


def blocks_with(tree: ConfigTree, name: str) -> Iterator[Directive]:
    """Блоки (включая корневые), в которых директива name задана напрямую."""
    seen: Set[int] = set()
    for d in tree.walk():
        if d.name == name and d.parent is not None and id(d.parent) not in seen:
            seen.add(id(d.parent))
            yield d.parent


__all__ = ["Ctx", "is_https", "rejects_handshake", "header_map", "flag", "split_target",
           "is_ip", "locations", "blocks_with", "parse_listen", "server_listens", "effective"]
