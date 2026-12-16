import os
import sys
from typing import List, Optional

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from nginx_conf_doctor.engine import run  # noqa: E402
from nginx_conf_doctor.findings import Finding  # noqa: E402
from nginx_conf_doctor.parser import loads  # noqa: E402


def check(text: str, only: Optional[List[str]] = None, context: str = "auto",
          config: Optional[dict] = None) -> List[Finding]:
    tree = loads(text, context=context)
    return run(tree, config or {}, only=only).findings


def rules_of(findings: List[Finding]) -> List[str]:
    return [f.rule for f in findings]


def full(http_body: str, main_extra: str = "") -> str:
    """Полный конфиг (контекст main) с заданным телом http."""
    return f"{main_extra}\nevents {{}}\nhttp {{\n{http_body}\n}}\n"


@pytest.fixture
def demo_dir(tmp_path):
    from nginx_conf_doctor.demo import write_demo
    write_demo(str(tmp_path))
    return tmp_path
