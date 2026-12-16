"""Модель находки и реестр правил."""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Callable, Dict, Iterable, List, Optional, Tuple

SEVERITIES = ("error", "warning", "info")
SEVERITY_RANK = {"error": 3, "warning": 2, "info": 1, "never": 99}
CATEGORIES = {
    "syntax": "Синтаксис",
    "security": "Безопасность",
    "tls": "TLS/HTTPS",
    "proxy": "Проксирование",
    "routing": "Маршрутизация",
    "correctness": "Корректность",
    "performance": "Производительность",
}


@dataclass
class Finding:
    rule: str
    severity: str
    category: str
    message: str
    file: str
    line: int
    col: int = 1
    hint: str = ""
    context: str = ""

    def to_dict(self) -> Dict[str, object]:
        return asdict(self)

    def sort_key(self) -> Tuple[int, str, int, str]:
        return (-SEVERITY_RANK[self.severity], self.file, self.line, self.rule)


@dataclass
class Rule:
    id: str
    severity: str
    category: str
    title: str
    description: str
    fix: str
    check: Optional[Callable[..., Iterable[Tuple[object, str]]]] = field(default=None, repr=False)
    example_bad: str = ""
    example_good: str = ""

    def to_dict(self) -> Dict[str, object]:
        return {"id": self.id, "severity": self.severity, "category": self.category,
                "title": self.title, "description": self.description, "fix": self.fix,
                "example_bad": self.example_bad, "example_good": self.example_good}


REGISTRY: Dict[str, Rule] = {}


def register(id: str, severity: str, category: str, title: str, description: str, fix: str,
             bad: str = "", good: str = "") -> Callable:
    def deco(fn: Optional[Callable]) -> Callable:
        if id in REGISTRY:
            raise ValueError(f"правило {id} уже зарегистрировано")
        REGISTRY[id] = Rule(id, severity, category, title, description, fix, fn,
                            bad.strip("\n"), good.strip("\n"))
        return fn
    return deco


def rules_sorted() -> List[Rule]:
    order = list(CATEGORIES)
    return sorted(REGISTRY.values(), key=lambda r: (order.index(r.category), r.id))
