"""Парсер конфигурации nginx: дерево директив, include, директивы игнорирования."""
from __future__ import annotations

import glob
import os
import re
from dataclasses import dataclass, field
from typing import Dict, Iterator, List, Optional, Set, Tuple

from .lexer import LexError, Token, tokenize

ALL = "*"

_IGNORE_RE = re.compile(r"^ncd-(ignore|disable-file)\b[:\s]*(.*)$", re.I)


@dataclass(eq=False)
class Directive:
    name: str
    args: List[str]
    file: str
    line: int
    col: int = 1
    block: Optional[List["Directive"]] = None
    parent: Optional["Directive"] = field(default=None, repr=False)
    end_line: Optional[int] = None
    virtual: bool = False
    quoted: List[bool] = field(default_factory=list)

    # --- навигация -------------------------------------------------------
    @property
    def is_block(self) -> bool:
        return self.block is not None

    def children(self, name: Optional[str] = None) -> List["Directive"]:
        if not self.block:
            return []
        if name is None:
            return list(self.block)
        return [d for d in self.block if d.name == name]

    def first(self, name: str) -> Optional["Directive"]:
        for d in self.block or []:
            if d.name == name:
                return d
        return None

    def ancestors(self) -> Iterator["Directive"]:
        p = self.parent
        while p is not None:
            yield p
            p = p.parent

    @property
    def context(self) -> str:
        """Имя контекста, в котором стоит директива (main/http/server/…)."""
        p = self.parent
        if p is None:
            return "main"
        return "main" if p.name == "#main" else p.name

    def walk(self) -> Iterator["Directive"]:
        for d in self.block or []:
            yield d
            if d.block is not None:
                yield from d.walk()

    def enclosing(self, name: str) -> Optional["Directive"]:
        for a in self.ancestors():
            if a.name == name:
                return a
        return None

    def text(self) -> str:
        parts = [self.name] + [_quote(a) for a in self.args]
        return " ".join(parts) + (" {…}" if self.is_block else ";")

    def __repr__(self) -> str:  # pragma: no cover - отладка
        return f"<{self.name} {' '.join(self.args)} @{self.file}:{self.line}>"


def _quote(a: str) -> str:
    if a == "" or re.search(r"[\s;{}#'\"]", a):
        return '"' + a.replace("\\", "\\\\").replace('"', '\\"') + '"'
    return a


@dataclass
class ParseIssue:
    rule: str
    message: str
    file: str
    line: int
    col: int = 1


@dataclass
class IncludeRecord:
    file: str
    line: int
    pattern: str
    matched: List[str]


@dataclass
class ConfigTree:
    root: Directive
    main_file: str
    context: str
    files: Dict[str, str] = field(default_factory=dict)
    issues: List[ParseIssue] = field(default_factory=list)
    includes: List[IncludeRecord] = field(default_factory=list)
    # file -> line -> set правил (ALL = все)
    ignores: Dict[str, Dict[int, Set[str]]] = field(default_factory=dict)
    file_disables: Dict[str, Set[str]] = field(default_factory=dict)

    def walk(self) -> Iterator[Directive]:
        return self.root.walk()

    def find(self, name: str) -> List[Directive]:
        return [d for d in self.walk() if d.name == name]

    def servers(self) -> List[Directive]:
        return [d for d in self.walk() if d.name == "server" and d.context == "http"]

    def is_ignored(self, rule: str, file: str, line: int) -> bool:
        fd = self.file_disables.get(file, set())
        if ALL in fd or rule in fd:
            return True
        rules = self.ignores.get(file, {}).get(line)
        return bool(rules) and (ALL in rules or rule in rules)


STANDARD_ROOTS = ("/etc/nginx/", "/usr/local/nginx/conf/", "/usr/local/etc/nginx/", "/opt/nginx/conf/")

MAIN_HINTS = {"http", "events", "stream", "mail", "worker_processes", "user", "pid",
              "worker_rlimit_nofile", "load_module", "error_log_main"}
HTTP_HINTS = {"server", "upstream", "map", "geo", "limit_req_zone", "limit_conn_zone",
              "log_format", "proxy_cache_path", "split_clients"}
SERVER_HINTS = {"location", "listen", "server_name"}


def detect_context(top: List[Directive]) -> str:
    names = {d.name for d in top}
    if names & MAIN_HINTS:
        return "main"
    if names & HTTP_HINTS:
        return "http"
    if names & SERVER_HINTS:
        return "server"
    return "http"


class _Parser:
    def __init__(self, base_dir: str, display_base: str) -> None:
        self.base_dir = base_dir
        self.display_base = display_base
        self.files: Dict[str, str] = {}
        self.issues: List[ParseIssue] = []
        self.includes: List[IncludeRecord] = []
        self.ignores: Dict[str, Dict[int, Set[str]]] = {}
        self.file_disables: Dict[str, Set[str]] = {}
        self._stack: List[str] = []

    def display(self, path: str) -> str:
        try:
            rel = os.path.relpath(path, self.display_base)
        except ValueError:
            rel = path
        if rel.startswith(".."):
            rel = path
        return rel.replace(os.sep, "/")

    # ------------------------------------------------------------------
    def parse_file(self, path: str) -> List[Directive]:
        real = os.path.realpath(path)
        disp = self.display(path)
        if real in self._stack:
            self.issues.append(ParseIssue("include-cycle",
                                          f"циклический include файла {disp}", disp, 1))
            return []
        try:
            with open(path, encoding="utf-8", errors="replace") as fh:
                text = fh.read()
        except OSError as exc:
            self.issues.append(ParseIssue("include-not-found",
                                          f"не удалось прочитать {disp}: {exc.strerror}", disp, 1))
            return []
        self._stack.append(real)
        try:
            return self.parse_text(text, disp)
        finally:
            self._stack.pop()

    def parse_text(self, text: str, disp: str) -> List[Directive]:
        self.files[disp] = text
        try:
            tokens = tokenize(text)
        except LexError as exc:
            self.issues.append(ParseIssue("syntax-error", exc.message, disp, exc.line, exc.col))
            return []
        self._collect_ignores(tokens, disp)
        tokens = [t for t in tokens if t.kind != "comment"]
        pos = 0
        top: List[Directive] = []
        pos = self._parse_block(tokens, pos, top, disp, None)
        return top

    def _collect_ignores(self, tokens: List[Token], disp: str) -> None:
        last_code_line = 0
        pending: List[Set[str]] = []
        lines = self.ignores.setdefault(disp, {})
        for t in tokens:
            if t.kind == "comment":
                m = _IGNORE_RE.match(t.value)
                if not m:
                    continue
                kind = m.group(1).lower()
                raw = [r for r in re.split(r"[\s,]+", m.group(2)) if r]
                rules = set(raw) if raw else {ALL}
                if kind == "disable-file":
                    self.file_disables.setdefault(disp, set()).update(rules)
                elif t.line == last_code_line:
                    lines.setdefault(t.line, set()).update(rules)
                else:
                    pending.append(rules)
            else:
                if pending and t.line != last_code_line:
                    for r in pending:
                        lines.setdefault(t.line, set()).update(r)
                    pending = []
                last_code_line = t.line

    def _parse_block(self, tokens: List[Token], pos: int, out: List[Directive],
                     disp: str, opener: Optional[Directive]) -> int:
        n = len(tokens)
        while pos < n:
            t = tokens[pos]
            if t.kind == "}":
                if opener is None:
                    self.issues.append(ParseIssue("syntax-error", "лишняя закрывающая скобка '}'",
                                                  disp, t.line, t.col))
                    pos += 1
                    continue
                opener.end_line = t.line
                return pos + 1
            if t.kind in (";", "{"):
                self.issues.append(ParseIssue("syntax-error", f"неожиданный символ '{t.value}'",
                                              disp, t.line, t.col))
                pos += 1
                continue
            # имя директивы
            name_tok = t
            pos += 1
            args: List[str] = []
            quoted: List[bool] = []
            terminated = False
            while pos < n:
                a = tokens[pos]
                if a.kind == "word":
                    args.append(a.value)
                    quoted.append(a.quoted)
                    pos += 1
                    continue
                break
            d = Directive(name_tok.value, args, disp, name_tok.line, name_tok.col, quoted=quoted)
            if pos >= n:
                self.issues.append(ParseIssue(
                    "syntax-error",
                    f"директива '{d.name}' не завершена ';' (конец файла)",
                    disp, d.line, d.col))
                out.append(d)
                return pos
            a = tokens[pos]
            if a.kind == ";":
                pos += 1
                terminated = True
                out.append(d)
            elif a.kind == "{":
                pos += 1
                d.block = []
                out.append(d)
                pos = self._parse_block(tokens, pos, d.block, disp, d)
                if d.end_line is None:
                    self.issues.append(ParseIssue(
                        "syntax-error", f"блок '{d.name}' не закрыт '}}'", disp, d.line, d.col))
                    return pos
                terminated = True
            elif a.kind == "}":
                self.issues.append(ParseIssue(
                    "syntax-error",
                    f"пропущена ';' после директивы '{d.name}'", disp, d.line, d.col))
                out.append(d)
                terminated = True  # '}' обработает внешний цикл
            if terminated and d.name == "include" and not d.is_block and args:
                out.extend(self._include(d, disp))
        return pos

    def _include(self, d: Directive, disp: str) -> List[Directive]:
        pattern = d.args[0]
        is_abs = os.path.isabs(pattern) or pattern.startswith("/")  # /etc/… и на Windows
        path = pattern if is_abs else os.path.join(self.base_dir, pattern)
        if is_abs and not glob.glob(path):
            # конфиг скопирован с сервера: /etc/nginx/x.conf → <папка конфига>/x.conf
            for root in STANDARD_ROOTS:
                if pattern.startswith(root):
                    alt = os.path.join(self.base_dir, *pattern[len(root):].split("/"))
                    if glob.glob(alt):
                        path = alt
                    break
        has_glob = any(c in pattern for c in "*?[")
        if has_glob:
            matched = sorted(glob.glob(path))
        else:
            matched = [path] if os.path.isfile(path) else []
        self.includes.append(IncludeRecord(disp, d.line, pattern, [self.display(m) for m in matched]))
        if not matched and not has_glob:
            if os.path.basename(pattern) in ("mime.types", "fastcgi_params", "fastcgi.conf",
                                             "proxy_params", "uwsgi_params", "scgi_params",
                                             "koi-utf", "koi-win", "win-utf"):
                return []  # стандартные файлы дистрибутива — не ошибка
            self.issues.append(ParseIssue("include-not-found",
                                          f"файл include не найден: {pattern}", disp, d.line, d.col))
            return []
        result: List[Directive] = []
        for m in matched:
            if os.path.isdir(m):
                continue
            result.extend(self.parse_file(m))
        return result


def _link(parent: Directive, items: List[Directive]) -> None:
    for d in items:
        d.parent = parent
        if d.block is not None:
            _link(d, d.block)


def _wrap(top: List[Directive], context: str, file: str) -> Directive:
    root = Directive("#main", [], file, 0, block=[], virtual=True)
    if context == "main":
        root.block = top
    elif context == "http":
        http = Directive("http", [], file, 0, block=top, virtual=True)
        root.block = [http]
    elif context == "server":
        server = Directive("server", [], file, 0, block=top, virtual=True)
        http = Directive("http", [], file, 0, block=[server], virtual=True)
        root.block = [http]
    else:
        raise ValueError(f"неизвестный контекст: {context}")
    _link(root, root.block)
    return root


def load(path: str, context: str = "auto", prefix: Optional[str] = None) -> ConfigTree:
    """Загружает конфигурацию из файла со всеми include."""
    path = os.path.abspath(path)
    base = os.path.abspath(prefix) if prefix else os.path.dirname(path)
    p = _Parser(base, os.path.dirname(path))
    top = p.parse_file(path)
    disp = p.display(path)
    ctx = detect_context(top) if context == "auto" else context
    root = _wrap(top, ctx, disp)
    return ConfigTree(root, disp, ctx, p.files, p.issues, p.includes, p.ignores, p.file_disables)


def loads(text: str, context: str = "auto", file: str = "nginx.conf",
          base_dir: Optional[str] = None) -> ConfigTree:
    """Разбирает текст конфигурации (include — относительно base_dir)."""
    base = os.path.abspath(base_dir or os.getcwd())
    p = _Parser(base, base)
    top = p.parse_text(text, file)
    ctx = detect_context(top) if context == "auto" else context
    root = _wrap(top, ctx, file)
    return ConfigTree(root, file, ctx, p.files, p.issues, p.includes, p.ignores, p.file_disables)


def effective(node: Directive, name: str) -> Tuple[List[Directive], Optional[Directive]]:
    """Наследуемое значение директивы: ищет в блоке node и выше.

    Возвращает (директивы, блок, где они заданы). Как в nginx: если директива
    задана на текущем уровне, значения с верхних уровней не наследуются.
    """
    cur: Optional[Directive] = node
    while cur is not None:
        found = cur.children(name)
        if found:
            return found, cur
        cur = cur.parent
    return [], None


def dump(tree: ConfigTree, indent: str = "    ") -> str:
    """Развёрнутый конфиг (как `nginx -T`) с пометками о файлах."""
    lines: List[str] = []

    def emit(items: List[Directive], level: int, cur_file: str) -> None:
        for d in items:
            if d.file != cur_file and not d.virtual:
                lines.append(f"{indent * level}# --- {d.file}")
                cur_file = d.file
            if d.virtual:
                emit(d.block or [], level, cur_file)
                continue
            prefix = indent * level
            if d.is_block:
                head = " ".join([d.name] + [_quote(a) for a in d.args])
                lines.append(f"{prefix}{head} {{")
                emit(d.block or [], level + 1, d.file)
                lines.append(f"{prefix}}}")
            elif d.name == "include":
                lines.append(f"{prefix}# {d.text()}")
            else:
                lines.append(prefix + d.text())

    emit(tree.root.block or [], 0, tree.main_file)
    return "\n".join(lines) + "\n"
