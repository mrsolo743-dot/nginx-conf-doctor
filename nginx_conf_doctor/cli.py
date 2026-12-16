"""Командная строка nginx-conf-doctor."""
from __future__ import annotations

import argparse
import json
import os
import sys
from typing import List, Optional

from . import __version__
from .demo import write_demo
from .engine import CONFIG_NAME, DEFAULT_CONFIG, ConfigError, load_config, run
from .findings import CATEGORIES, REGISTRY, SEVERITIES, rules_sorted
from .graph import build, to_dot, to_json, to_mermaid
from .locmatch import match_url
from .parser import dump, load
from .report import FORMATS, render

EXIT_OK, EXIT_FINDINGS, EXIT_USAGE = 0, 1, 2


def _out(text: str, path: Optional[str]) -> None:
    if path and path != "-":
        d = os.path.dirname(os.path.abspath(path))
        os.makedirs(d, exist_ok=True)
        with open(path, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)
        print(f"Записано: {path}", file=sys.stderr)
    else:
        try:
            sys.stdout.write(text)
        except UnicodeEncodeError:  # консоль Windows без UTF-8
            sys.stdout.buffer.write(text.encode("utf-8"))
        sys.stdout.flush()


def _resolve(path: str) -> str:
    if os.path.isdir(path):
        cand = os.path.join(path, "nginx.conf")
        if os.path.isfile(cand):
            return cand
        raise FileNotFoundError(f"в папке {path} нет nginx.conf — укажите файл явно")
    if not os.path.isfile(path):
        raise FileNotFoundError(f"файл не найден: {path}")
    return path


def _split(values: Optional[List[str]]) -> List[str]:
    out: List[str] = []
    for v in values or []:
        out.extend(x.strip() for x in v.split(",") if x.strip())
    return out


def _err(msg: str) -> int:
    print(f"nginx-conf-doctor: ошибка: {msg}", file=sys.stderr)
    return EXIT_USAGE


# ---------------------------------------------------------------- команды
def cmd_check(a: argparse.Namespace) -> int:
    try:
        path = _resolve(a.path)
        cfg = load_config(a.config, None if a.no_config else os.path.dirname(os.path.abspath(path)))
    except (FileNotFoundError, ConfigError) as exc:
        return _err(str(exc))
    if a.no_config and not a.config:
        cfg = dict(DEFAULT_CONFIG)
    disable = _split(a.disable)
    only = _split(a.only)
    for rid in disable + only:
        if rid not in REGISTRY:
            return _err(f"неизвестное правило '{rid}' (список: nginx-conf-doctor rules)")
    tree = load(path, context=a.context, prefix=a.prefix)
    report = run(tree, cfg, only=only or None, extra_disable=disable)
    color = a.color if a.color is not None else (a.format == "text" and not a.output and sys.stdout.isatty())
    prefix = a.path_prefix
    if prefix is None:
        prefix = os.path.relpath(os.path.dirname(os.path.abspath(path))).replace(os.sep, "/")
    _out(render(report, a.format, color=color, hints=not a.no_hints, path_prefix=prefix), a.output)
    if a.output and a.format != "text":
        from .report import totals_line
        print(totals_line(report), file=sys.stderr)
    fail_on = a.fail_on or str(cfg.get("fail_on") or "error")
    min_score = a.min_score if a.min_score is not None else cfg.get("min_score")
    failed = report.exceeds(fail_on)
    if min_score is not None and report.score < int(min_score):  # type: ignore[arg-type]
        print(f"оценка {report.score} ниже порога {min_score}", file=sys.stderr)
        failed = True
    return EXIT_FINDINGS if failed else EXIT_OK


def cmd_match(a: argparse.Namespace) -> int:
    try:
        path = _resolve(a.path)
    except FileNotFoundError as exc:
        return _err(str(exc))
    tree = load(path, context=a.context, prefix=a.prefix)
    results = [match_url(tree, u) for u in a.urls]
    if a.format == "json":
        _out(json.dumps([r.to_dict() for r in results], ensure_ascii=False, indent=2) + "\n", None)
        return EXIT_OK if all(r.server for r in results) else EXIT_FINDINGS
    out: List[str] = []
    for r in results:
        out.append(f"{r.url}")
        out.append(f"  host={r.host} port={r.port} uri={r.uri}")
        if r.server is None:
            out.append(f"  ✗ {r.server_reason}")
            out.append("")
            continue
        out.append(f"  server:   {r.server.file}:{r.server.line} — {r.server_reason}")
        if r.location is not None:
            out.append(f"  location: {' '.join(r.location.args)} ({r.location.file}:{r.location.line}, "
                       f"совпадение: {r.kind})")
        else:
            out.append("  location: — (обрабатывает server)")
        out.append(f"  обработчик: {r.handler}")
        for k, v in r.details.items():
            out.append(f"    {k}: {v}")
        if a.trace:
            out.append("  ход выбора:")
            out.extend(f"    · {t}" for t in r.trace)
        out.append("")
    _out("\n".join(out), None)
    return EXIT_OK if all(r.server for r in results) else EXIT_FINDINGS


def cmd_graph(a: argparse.Namespace) -> int:
    try:
        path = _resolve(a.path)
    except FileNotFoundError as exc:
        return _err(str(exc))
    model = build(load(path, context=a.context, prefix=a.prefix))
    text = {"mermaid": to_mermaid, "dot": to_dot, "json": to_json}[a.format](model)
    _out(text, a.output)
    return EXIT_OK


def cmd_dump(a: argparse.Namespace) -> int:
    try:
        path = _resolve(a.path)
    except FileNotFoundError as exc:
        return _err(str(exc))
    tree = load(path, context=a.context, prefix=a.prefix)
    if a.json:
        def node(d):  # type: ignore[no-untyped-def]
            item = {"directive": d.name, "args": d.args, "file": d.file, "line": d.line}
            if d.is_block:
                item["block"] = [node(c) for c in d.children()]
            return item
        data = {"context": tree.context, "files": sorted(tree.files),
                "config": [node(d) for d in tree.root.walk() if d.parent is tree.root],
                "errors": [vars(i) for i in tree.issues]}
        _out(json.dumps(data, ensure_ascii=False, indent=2) + "\n", a.output)
    else:
        _out(dump(tree), a.output)
    return EXIT_OK if not tree.issues else EXIT_FINDINGS


def cmd_rules(a: argparse.Namespace) -> int:
    rs = rules_sorted()
    if a.format == "json":
        _out(json.dumps([r.to_dict() for r in rs], ensure_ascii=False, indent=2) + "\n", None)
    elif a.format == "markdown":
        lines = ["| Правило | Уровень | Категория | Описание |", "|---|---|---|---|"]
        for r in rs:
            lines.append(f"| `{r.id}` | {r.severity} | {CATEGORIES[r.category]} | {r.title} |")
        _out("\n".join(lines) + "\n", None)
    else:
        cur = None
        lines = []
        for r in rs:
            if r.category != cur:
                cur = r.category
                lines.append(f"\n{CATEGORIES[cur]}")
            lines.append(f"  {r.id:<34} {r.severity:<8} {r.title}")
        lines.append(f"\nВсего правил: {len(rs)}")
        _out("\n".join(lines).lstrip("\n") + "\n", None)
    return EXIT_OK


def cmd_explain(a: argparse.Namespace) -> int:
    r = REGISTRY.get(a.rule)
    if r is None:
        import difflib
        close = difflib.get_close_matches(a.rule, list(REGISTRY), n=3)
        hint = f" Похожие: {', '.join(close)}" if close else ""
        return _err(f"правило '{a.rule}' не найдено.{hint}")
    out = [f"{r.id} — {r.title}", f"Уровень: {r.severity} · категория: {CATEGORIES[r.category]}", "",
           r.description, "", f"Как исправить: {r.fix}"]
    if r.example_bad:
        out += ["", "Плохо:", *("    " + l for l in r.example_bad.splitlines())]
    if r.example_good:
        out += ["", "Хорошо:", *("    " + l for l in r.example_good.splitlines())]
    out += ["", f"Отключить: \"disable\": [\"{r.id}\"] в {CONFIG_NAME} или "
                f"комментарий `# ncd-ignore {r.id}` над строкой."]
    _out("\n".join(out) + "\n", None)
    return EXIT_OK


def cmd_demo(a: argparse.Namespace) -> int:
    target = a.dir
    if os.path.exists(os.path.join(target, "before")) and not a.force:
        return _err(f"{target}/before уже существует (используйте --force)")
    files = write_demo(target)
    print(f"Создано {len(files)} файлов в {target}/before и {target}/after")
    print(f"Попробуйте: nginx-conf-doctor check {target}/before/nginx.conf")
    return EXIT_OK


def cmd_init(a: argparse.Namespace) -> int:
    path = os.path.join(a.dir, CONFIG_NAME)
    if os.path.exists(path) and not a.force:
        return _err(f"{path} уже существует (используйте --force)")
    data = {
        "disable": [],
        "severity": {},
        "extra_directives": [],
        "hsts_min_age": DEFAULT_CONFIG["hsts_min_age"],
        "fail_on": "error",
        "min_score": None,
    }
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        json.dump(data, fh, ensure_ascii=False, indent=2)
        fh.write("\n")
    print(f"Создан {path}")
    return EXIT_OK


# ---------------------------------------------------------------- argparse
def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="nginx-conf-doctor",
        description="Линтер и аудитор конфигурации nginx: безопасность, TLS, маршрутизация, "
                    "производительность — без запуска nginx и без сети.")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = p.add_subparsers(dest="cmd", metavar="команда")

    def common(sp: argparse.ArgumentParser) -> None:
        sp.add_argument("path", help="nginx.conf, файл сайта или папка с nginx.conf")
        sp.add_argument("--context", choices=["auto", "main", "http", "server"], default="auto",
                        help="контекст верхнего уровня файла (по умолчанию определяется сам)")
        sp.add_argument("--prefix", help="папка, от которой считаются относительные include "
                                         "(по умолчанию — папка файла)")

    c = sub.add_parser("check", help="проверить конфигурацию")
    common(c)
    c.add_argument("-f", "--format", choices=FORMATS, default="text")
    c.add_argument("-o", "--output", help="записать отчёт в файл")
    c.add_argument("--fail-on", choices=[*SEVERITIES, "never"],
                   help="код выхода 1, если есть находки этого уровня и выше (по умолчанию error)")
    c.add_argument("--min-score", type=int, help="код выхода 1, если оценка ниже порога")
    c.add_argument("--config", help=f"путь к {CONFIG_NAME}")
    c.add_argument("--no-config", action="store_true", help="не искать файл настроек")
    c.add_argument("--disable", action="append", metavar="ПРАВИЛА", help="отключить правила (через запятую)")
    c.add_argument("--only", action="append", metavar="ПРАВИЛА", help="запустить только эти правила")
    c.add_argument("--path-prefix", help="префикс путей для github/sarif (по умолчанию — папка конфига)")
    c.add_argument("--no-hints", action="store_true", help="не печатать подсказки в text")
    g = c.add_mutually_exclusive_group()
    g.add_argument("--color", dest="color", action="store_true", default=None)
    g.add_argument("--no-color", dest="color", action="store_false")
    c.set_defaults(func=cmd_check)

    m = sub.add_parser("match", help="какой server и location обработают URL")
    common(m)
    m.add_argument("urls", nargs="+", help="URL или путь, например https://site.ru/static/a.png")
    m.add_argument("-f", "--format", choices=["text", "json"], default="text")
    m.add_argument("--trace", action="store_true", help="показать ход выбора location")
    m.set_defaults(func=cmd_match)

    gr = sub.add_parser("graph", help="карта server → location → upstream")
    common(gr)
    gr.add_argument("-f", "--format", choices=["mermaid", "dot", "json"], default="mermaid")
    gr.add_argument("-o", "--output")
    gr.set_defaults(func=cmd_graph)

    d = sub.add_parser("dump", help="развёрнутый конфиг со всеми include (как nginx -T)")
    common(d)
    d.add_argument("--json", action="store_true", help="дерево директив в JSON")
    d.add_argument("-o", "--output")
    d.set_defaults(func=cmd_dump)

    r = sub.add_parser("rules", help="список правил")
    r.add_argument("-f", "--format", choices=["text", "json", "markdown"], default="text")
    r.set_defaults(func=cmd_rules)

    e = sub.add_parser("explain", help="подробно о правиле")
    e.add_argument("rule")
    e.set_defaults(func=cmd_explain)

    dm = sub.add_parser("demo", help="создать демо-конфиги before/after")
    dm.add_argument("dir", nargs="?", default="ncd-demo")
    dm.add_argument("--force", action="store_true")
    dm.set_defaults(func=cmd_demo)

    i = sub.add_parser("init", help=f"создать {CONFIG_NAME}")
    i.add_argument("dir", nargs="?", default=".")
    i.add_argument("--force", action="store_true")
    i.set_defaults(func=cmd_init)
    return p


def _utf8_streams() -> None:
    """В Windows вывод в файл/конвейер идёт в cp1251/cp1252 — переключаем на UTF-8."""
    for stream in (sys.stdout, sys.stderr):
        enc = (getattr(stream, "encoding", "") or "").lower().replace("-", "")
        if enc != "utf8" and hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8")
            except (ValueError, OSError):  # pragma: no cover
                pass


def main(argv: Optional[List[str]] = None) -> int:
    _utf8_streams()
    parser = build_parser()
    a = parser.parse_args(argv)
    if not getattr(a, "func", None):
        parser.print_help()
        return EXIT_USAGE
    return int(a.func(a))


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
