"""Карта конфигурации: server → location → upstream/бэкенд. Форматы JSON, Mermaid, DOT."""
from __future__ import annotations

import json
import re
from typing import Dict, List, Optional

from .locmatch import parse_location, server_listens, server_names
from .parser import ConfigTree, Directive
from .rules._util import is_https, split_target

PASS = ("proxy_pass", "fastcgi_pass", "uwsgi_pass", "grpc_pass", "scgi_pass")


def _handler(node: Directive) -> Dict[str, Optional[str]]:
    for name in PASS:
        d = node.first(name)
        if d is not None and d.args:
            return {"kind": name, "target": d.args[0]}
    r = node.first("return")
    if r is not None:
        return {"kind": "return", "target": " ".join(r.args)}
    rw = node.first("rewrite")
    if rw is not None and len(rw.args) >= 2:
        return {"kind": "rewrite", "target": " ".join(rw.args[1:])}
    if node.first("stub_status") is not None:
        return {"kind": "stub_status", "target": None}
    a = node.first("alias")
    if a is not None and a.args:
        return {"kind": "alias", "target": a.args[0]}
    rt = node.first("root")
    if rt is not None and rt.args:
        return {"kind": "root", "target": rt.args[0]}
    return {"kind": "static", "target": None}


def build(tree: ConfigTree) -> Dict[str, object]:
    ups = {}
    for d in tree.walk():
        if d.name == "upstream" and d.args and d.context in ("http", "main"):
            ups[d.args[0]] = {
                "name": d.args[0], "file": d.file, "line": d.line,
                "servers": [" ".join(s.args) for s in d.children("server")],
                "keepalive": bool(d.children("keepalive")),
            }
    servers: List[Dict[str, object]] = []

    def collect(block: Directive, out: List[Dict[str, object]], depth: int) -> None:
        for loc in block.children("location"):
            spec = parse_location(loc)
            h = _handler(loc)
            upstream = None
            if h["kind"] in PASS and h["target"]:
                _, host, _ = split_target(h["target"])
                if host in ups:
                    upstream = host
            out.append({"match": spec.label(), "modifier": spec.modifier or "prefix",
                        "file": loc.file, "line": loc.line, "depth": depth,
                        "handler": h["kind"], "target": h["target"], "upstream": upstream})
            collect(loc, out, depth + 1)

    for i, s in enumerate(tree.servers()):
        locs: List[Dict[str, object]] = []
        collect(s, locs, 0)
        root = s.first("root")
        servers.append({
            "id": f"s{i}", "file": s.file, "line": s.line,
            "names": [n for n in server_names(s) if n] or ["(без имени)"],
            "listen": [f"{l.key()}{' ssl' if l.ssl else ''}{' default' if l.default else ''}"
                       for l in server_listens(s)],
            "https": is_https(s),
            "server_handler": "return" if s.first("return") else None,
            "server_target": " ".join(s.first("return").args) if s.first("return") else None,
            "root": root.args[0] if root is not None and root.args else None,
            "locations": locs,
        })
    return {"servers": servers, "upstreams": list(ups.values())}


def _mid(text: str) -> str:
    return re.sub(r"[^A-Za-z0-9_]", "_", text)


def _mlabel(text: str) -> str:
    return text.replace('"', "#quot;").replace("<", "#lt;").replace(">", "#gt;")


def to_mermaid(model: Dict[str, object]) -> str:
    lines = ["flowchart LR"]
    for up in model["upstreams"]:  # type: ignore[union-attr]
        uid = "up_" + _mid(up["name"])
        body = "<br/>".join(_mlabel(x) for x in [f"upstream {up['name']}"] + list(up["servers"]))
        lines.append(f'    {uid}[("{body}")]')
    for s in model["servers"]:  # type: ignore[union-attr]
        sid = s["id"]
        title = _mlabel(", ".join(s["names"])) + "<br/>" + _mlabel(" · ".join(s["listen"]))
        lines.append(f'    {sid}["{title}"]')
        if s.get("server_target"):
            lines.append(f'    {sid}_ret>"{_mlabel("return " + s["server_target"])}"]')
            lines.append(f"    {sid} -.-> {sid}_ret")
        for j, loc in enumerate(s["locations"]):
            lid = f"{sid}_l{j}"
            lines.append(f'    {lid}("{_mlabel("location " + loc["match"])}")')
            lines.append(f"    {sid} --> {lid}")
            if loc["upstream"]:
                lines.append(f"    {lid} --> up_{_mid(loc['upstream'])}")
            elif loc["target"] and loc["handler"] != "root":
                tid = f"{lid}_t"
                lines.append(f'    {tid}>"{_mlabel(loc["handler"] + " " + str(loc["target"]))}"]')
                lines.append(f"    {lid} -.-> {tid}")
    return "\n".join(lines) + "\n"


def _dq(text: str) -> str:
    return '"' + text.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n") + '"'


def to_dot(model: Dict[str, object]) -> str:
    lines = ["digraph nginx {", "    rankdir=LR;", '    node [fontname="Helvetica", fontsize=10];']
    for up in model["upstreams"]:  # type: ignore[union-attr]
        label = "\n".join([f"upstream {up['name']}"] + list(up["servers"]))
        lines.append(f'    {_dq("up_" + up["name"])} [shape=cylinder, label={_dq(label)}];')
    for s in model["servers"]:  # type: ignore[union-attr]
        label = ", ".join(s["names"]) + "\n" + " · ".join(s["listen"])
        color = "darkgreen" if s["https"] else "gray40"
        lines.append(f'    {s["id"]} [shape=box, style=rounded, color={color}, label={_dq(label)}];')
        for j, loc in enumerate(s["locations"]):
            lid = f"{s['id']}_l{j}"
            lines.append(f'    {lid} [shape=note, label={_dq("location " + loc["match"])}];')
            lines.append(f"    {s['id']} -> {lid};")
            if loc["upstream"]:
                lines.append(f'    {lid} -> {_dq("up_" + loc["upstream"])};')
            elif loc["target"] and loc["handler"] != "root":
                tid = f"{lid}_t"
                lines.append(f'    {tid} [shape=plaintext, label={_dq(loc["handler"] + " " + str(loc["target"]))}];')
                lines.append(f"    {lid} -> {tid} [style=dashed];")
    lines.append("}")
    return "\n".join(lines) + "\n"


def to_json(model: Dict[str, object]) -> str:
    return json.dumps(model, ensure_ascii=False, indent=2) + "\n"
