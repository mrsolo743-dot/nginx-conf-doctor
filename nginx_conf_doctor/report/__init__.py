"""Форматы отчётов: text, json, github, sarif, markdown, html."""
from __future__ import annotations

import json
from typing import Callable, Dict

from .. import __version__
from ..engine import Report
from ..findings import CATEGORIES, REGISTRY, Finding
from .html import render_html

FORMATS = ("text", "json", "github", "sarif", "markdown", "html")

SEV_RU = {"error": "ошибка", "warning": "предупреждение", "info": "замечание"}
_COLORS = {"error": "\033[31m", "warning": "\033[33m", "info": "\033[36m"}
_DIM = "\033[2m"
_BOLD = "\033[1m"
_RESET = "\033[0m"


def _plural(n: int, one: str, few: str, many: str) -> str:
    if n % 10 == 1 and n % 100 != 11:
        return one
    if 2 <= n % 10 <= 4 and not 12 <= n % 100 <= 14:
        return few
    return many


def totals_line(report: Report) -> str:
    c = report.counts
    e, w, i = c["error"], c["warning"], c["info"]
    return (f"{e} {_plural(e, 'ошибка', 'ошибки', 'ошибок')}, "
            f"{w} {_plural(w, 'предупреждение', 'предупреждения', 'предупреждений')}, "
            f"{i} {_plural(i, 'замечание', 'замечания', 'замечаний')} · оценка {report.score}/100")


def render_text(report: Report, color: bool = False, hints: bool = True, **_: object) -> str:
    def c(code: str, s: str) -> str:
        return f"{code}{s}{_RESET}" if color else s

    t = report.tree
    nfiles = len(t.files)
    nserv = len(t.servers())
    out = [c(_BOLD, f"nginx-conf-doctor {__version__}") +
           f" — {t.main_file} ({nfiles} {_plural(nfiles, 'файл', 'файла', 'файлов')}, "
           f"{nserv} server, контекст {t.context})", ""]
    if not report.findings:
        out.append(c("\033[32m", "Проблем не найдено ✓"))
    by_file: Dict[str, list] = {}
    for f in report.findings:
        by_file.setdefault(f.file, []).append(f)
    for file in sorted(by_file):
        out.append(c(_BOLD, file))
        for f in sorted(by_file[file], key=lambda x: (x.line, -len(x.severity))):
            sev = f"{f.severity:<7}"
            out.append(f"  {f.line:>4}:{f.col:<3} {c(_COLORS[f.severity], sev)} "
                       f"{c(_DIM, f.rule)}  {f.message}")
            if hints and f.hint:
                out.append(f"             {c(_DIM, '→ ' + f.hint)}")
        out.append("")
    out.append(totals_line(report)
               + (f" · подавлено: {report.suppressed}" if report.suppressed else ""))
    return "\n".join(out) + "\n"


def render_json(report: Report, **_: object) -> str:
    data = {
        "tool": "nginx-conf-doctor", "version": __version__,
        "config": report.tree.main_file,
        "summary": report.summary(),
        "files": sorted(report.tree.files),
        "findings": [f.to_dict() for f in report.findings],
    }
    return json.dumps(data, ensure_ascii=False, indent=2) + "\n"


def _join(prefix: str, file: str) -> str:
    if not prefix or prefix == ".":
        return file
    return prefix.rstrip("/") + "/" + file


def _gh_escape(s: str, prop: bool = False) -> str:
    s = s.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
    if prop:
        s = s.replace(":", "%3A").replace(",", "%2C")
    return s


def render_github(report: Report, path_prefix: str = "", **_: object) -> str:
    level = {"error": "error", "warning": "warning", "info": "notice"}
    lines = []
    for f in report.findings:
        file = _gh_escape(_join(path_prefix, f.file), True)
        title = _gh_escape(f"nginx-conf-doctor: {f.rule}", True)
        msg = _gh_escape(f.message + (f" → {f.hint}" if f.hint else ""))
        lines.append(f"::{level[f.severity]} file={file},line={max(f.line, 1)},col={f.col},"
                     f"title={title}::{msg}")
    lines.append(_gh_escape(f"nginx-conf-doctor: {totals_line(report)}"))
    return "\n".join(lines) + "\n"


def render_sarif(report: Report, path_prefix: str = "", **_: object) -> str:
    level = {"error": "error", "warning": "warning", "info": "note"}
    used = sorted({f.rule for f in report.findings})
    rules = []
    index: Dict[str, int] = {}
    for i, rid in enumerate(used):
        r = REGISTRY[rid]
        index[rid] = i
        rules.append({
            "id": r.id, "name": r.title,
            "shortDescription": {"text": r.title},
            "fullDescription": {"text": r.description},
            "help": {"text": r.fix, "markdown": r.fix},
            "defaultConfiguration": {"level": level[r.severity]},
            "properties": {"category": r.category, "tags": [r.category, "nginx"]},
        })
    results = []
    for f in report.findings:
        results.append({
            "ruleId": f.rule, "ruleIndex": index[f.rule], "level": level[f.severity],
            "message": {"text": f.message},
            "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": _join(path_prefix, f.file)},
                "region": {"startLine": max(f.line, 1), "startColumn": max(f.col, 1)},
            }}],
        })
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "nginx-conf-doctor", "version": __version__,
                                "informationUri": "https://github.com/mrsolo743-dot/nginx-conf-doctor",
                                "rules": rules}},
            "results": results,
        }],
    }
    return json.dumps(sarif, ensure_ascii=False, indent=2) + "\n"


def _md(s: str) -> str:
    return s.replace("|", "\\|").replace("\n", " ")


def render_markdown(report: Report, **_: object) -> str:
    icon = {"error": "🔴", "warning": "🟠", "info": "🔵"}
    out = [f"## nginx-conf-doctor: `{report.tree.main_file}`", "",
           f"**Оценка: {report.score}/100** — {totals_line(report).split(' · ')[0]}", ""]
    if report.findings:
        out += ["| | Правило | Файл | Сообщение |", "|---|---|---|---|"]
        for f in report.findings:
            out.append(f"| {icon[f.severity]} | `{f.rule}` | `{f.file}:{f.line}` | {_md(f.message)} |")
        out.append("")
        cats = {k: v for k, v in report.by_category().items() if v}
        out.append("По категориям: " + ", ".join(f"{CATEGORIES[k]} — {v}" for k, v in cats.items()))
    else:
        out.append("Проблем не найдено ✅")
    return "\n".join(out) + "\n"


RENDERERS: Dict[str, Callable[..., str]] = {
    "text": render_text, "json": render_json, "github": render_github,
    "sarif": render_sarif, "markdown": render_markdown, "html": render_html,
}


def render(report: Report, fmt: str, **opts: object) -> str:
    if fmt not in RENDERERS:
        raise ValueError(f"неизвестный формат: {fmt}")
    return RENDERERS[fmt](report, **opts)


__all__ = ["render", "FORMATS", "totals_line", "Finding"]
