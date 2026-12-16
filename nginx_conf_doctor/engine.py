"""Запуск правил, конфиг проверки, итоговый отчёт."""
from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Optional

from . import rules as _rules  # noqa: F401  — регистрирует правила
from .findings import CATEGORIES, REGISTRY, SEVERITIES, SEVERITY_RANK, Finding
from .parser import ConfigTree, Directive
from .rules import Ctx

CONFIG_NAME = ".nginx-conf-doctor.json"
WEIGHTS = {"error": 10, "warning": 4, "info": 1}

DEFAULT_CONFIG: Dict[str, object] = {
    "disable": [],
    "severity": {},
    "extra_directives": [],
    "hsts_min_age": 15552000,
    "fail_on": "error",
    "min_score": None,
}


class ConfigError(Exception):
    pass


def load_config(path: Optional[str] = None, start_dir: Optional[str] = None) -> Dict[str, object]:
    """Читает .nginx-conf-doctor.json (явный путь или поиск вверх от start_dir)."""
    cfg = dict(DEFAULT_CONFIG)
    found = path
    if found is None and start_dir:
        cur = os.path.abspath(start_dir)
        while True:
            cand = os.path.join(cur, CONFIG_NAME)
            if os.path.isfile(cand):
                found = cand
                break
            nxt = os.path.dirname(cur)
            if nxt == cur:
                break
            cur = nxt
    if found:
        try:
            with open(found, encoding="utf-8") as fh:
                data = json.load(fh)
        except (OSError, ValueError) as exc:
            raise ConfigError(f"не удалось прочитать {found}: {exc}") from exc
        if not isinstance(data, dict):
            raise ConfigError(f"{found}: ожидается JSON-объект")
        unknown = set(data) - set(DEFAULT_CONFIG) - {"$schema", "comment"}
        if unknown:
            raise ConfigError(f"{found}: неизвестные ключи {', '.join(sorted(unknown))}")
        for rid in list(data.get("disable", [])) + list(data.get("severity", {})):
            if rid not in REGISTRY:
                raise ConfigError(f"{found}: неизвестное правило '{rid}'")
        for rid, sev in data.get("severity", {}).items():
            if sev not in SEVERITIES:
                raise ConfigError(f"{found}: уровень '{sev}' для {rid} — допустимо {', '.join(SEVERITIES)}")
        cfg.update(data)
        cfg["_path"] = found
    return cfg


@dataclass
class Report:
    tree: ConfigTree
    findings: List[Finding]
    disabled: List[str] = field(default_factory=list)
    suppressed: int = 0

    @property
    def counts(self) -> Dict[str, int]:
        c = {s: 0 for s in SEVERITIES}
        for f in self.findings:
            c[f.severity] += 1
        return c

    @property
    def score(self) -> int:
        penalty = sum(WEIGHTS[f.severity] for f in self.findings)
        return max(0, 100 - penalty)

    def by_category(self) -> Dict[str, int]:
        out = {c: 0 for c in CATEGORIES}
        for f in self.findings:
            out[f.category] += 1
        return out

    def exceeds(self, fail_on: str) -> bool:
        threshold = SEVERITY_RANK[fail_on]
        return any(SEVERITY_RANK[f.severity] >= threshold for f in self.findings)

    def summary(self) -> Dict[str, object]:
        return {
            "files": len(self.tree.files),
            "servers": len(self.tree.servers()),
            "context": self.tree.context,
            "findings": len(self.findings),
            "counts": self.counts,
            "by_category": self.by_category(),
            "score": self.score,
            "suppressed": self.suppressed,
        }


def _source_line(tree: ConfigTree, file: str, line: int) -> str:
    text = tree.files.get(file)
    if text is None or line < 1:
        return ""
    lines = text.splitlines()
    return lines[line - 1].strip() if line <= len(lines) else ""


def run(tree: ConfigTree, config: Optional[Dict[str, object]] = None,
        only: Optional[Iterable[str]] = None, extra_disable: Iterable[str] = ()) -> Report:
    cfg = dict(DEFAULT_CONFIG)
    cfg.update(config or {})
    disabled = set(cfg.get("disable", [])) | set(extra_disable)  # type: ignore[arg-type]
    only_set = set(only) if only else None
    sev_over: Dict[str, str] = dict(cfg.get("severity", {}))  # type: ignore[arg-type]
    ctx = Ctx(tree, {k: v for k, v in cfg.items() if not k.startswith("_")})

    raw: List[Finding] = []
    for issue in tree.issues:
        meta = REGISTRY[issue.rule]
        raw.append(Finding(issue.rule, meta.severity, meta.category, issue.message,
                           issue.file, issue.line, issue.col, meta.fix))
    for rule in REGISTRY.values():
        if rule.check is None:
            continue
        if only_set is not None and rule.id not in only_set:
            continue
        if rule.id in disabled:
            continue
        for node, message in rule.check(ctx):
            d: Directive = node  # type: ignore[assignment]
            line = d.line
            if d.virtual:
                line = 1 if d.file in tree.files else 0
            raw.append(Finding(rule.id, rule.severity, rule.category, message, d.file, line,
                               d.col, rule.fix))

    out: List[Finding] = []
    seen = set()
    suppressed = 0
    for f in raw:
        if only_set is not None and f.rule not in only_set:
            continue
        if f.rule in disabled:
            continue
        key = (f.rule, f.file, f.line, f.message)
        if key in seen:
            continue
        seen.add(key)
        if tree.is_ignored(f.rule, f.file, f.line):
            suppressed += 1
            continue
        if f.rule in sev_over:
            f.severity = sev_over[f.rule]
        f.context = _source_line(tree, f.file, f.line)
        out.append(f)
    out.sort(key=Finding.sort_key)
    return Report(tree, out, sorted(disabled), suppressed)
