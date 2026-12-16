import json

import pytest

from nginx_conf_doctor.engine import run
from nginx_conf_doctor.graph import build, to_dot, to_json, to_mermaid
from nginx_conf_doctor.parser import load, loads
from nginx_conf_doctor.report import FORMATS, render, totals_line


@pytest.fixture
def report(demo_dir):
    return run(load(str(demo_dir / "before" / "nginx.conf")))


def test_text_report(report):
    out = render(report, "text")
    assert "conf.d/shop.conf" in out and "alias-traversal" in out and "→" in out
    assert totals_line(report) in out
    assert "\033[" not in out
    assert "\033[31m" in render(report, "text", color=True)
    assert "→" not in render(report, "text", hints=False)


def test_text_report_clean():
    out = render(run(loads("events {}\nhttp { server_tokens off; gzip on; gzip_types a/b; }")), "text")
    assert "Проблем не найдено" in out and "0 ошибок" in out


def test_json_report(report):
    data = json.loads(render(report, "json"))
    assert data["tool"] == "nginx-conf-doctor"
    assert data["summary"]["counts"]["error"] == report.counts["error"]
    assert {"rule", "severity", "file", "line", "message", "hint", "context"} <= set(data["findings"][0])


def test_github_annotations(report):
    out = render(report, "github", path_prefix="deploy/nginx").splitlines()
    assert out[0].startswith("::error file=deploy/nginx/conf.d/shop.conf,line=")
    assert any(l.startswith("::notice ") for l in out)
    assert "title=nginx-conf-doctor%3A " in out[0]


def test_github_escaping():
    r = run(loads("server_tokens on;\n"), only=["server-tokens"])
    r.findings[0].message = "a%b\nc"
    out = render(r, "github")
    assert "a%25b%0Ac" in out


def test_sarif(report):
    data = json.loads(render(report, "sarif", path_prefix="."))
    run_ = data["runs"][0]
    assert data["version"] == "2.1.0"
    ids = [r["id"] for r in run_["tool"]["driver"]["rules"]]
    assert len(ids) == len(set(ids))
    res = run_["results"][0]
    assert ids[res["ruleIndex"]] == res["ruleId"]
    assert res["level"] in ("error", "warning", "note")
    loc = res["locations"][0]["physicalLocation"]
    assert loc["region"]["startLine"] >= 1 and not loc["artifactLocation"]["uri"].startswith("./")


def test_markdown(report):
    out = render(report, "markdown")
    assert out.startswith("## nginx-conf-doctor") and "| 🔴 | `alias-traversal`" in out
    assert "По категориям" in out


def test_html_is_self_contained(report):
    out = render(report, "html")
    assert out.startswith("<!DOCTYPE html>")
    assert "http://" not in out.split("<script id=\"data\"")[0].replace("http://www.w3.org", "")
    assert "<script src" not in out and "<link " not in out
    payload = out.split('<script id="data" type="application/json">')[1].split("</script>")[0]
    data = json.loads(payload.replace("<\\/", "</"))
    assert len(data["findings"]) == len(report.findings) and "conf.d/shop.conf" in data["files"]


def test_html_escapes_script_end():
    r = run(loads('add_header X "</script><b>";'))
    out = render(r, "html")
    assert out.count("</script>") == 2  # только два настоящих закрывающих тега


def test_all_formats_render(report):
    for fmt in FORMATS:
        assert render(report, fmt)
    with pytest.raises(ValueError):
        render(report, "pdf")


def test_graph_model_and_formats(demo_dir):
    model = build(load(str(demo_dir / "after" / "nginx.conf")))
    names = [s["names"] for s in model["servers"]]
    assert ["shop.example.com"] in names and ["_"] in names
    shop = [s for s in model["servers"] if s["names"] == ["shop.example.com"] and s["https"]][0]
    api = [l for l in shop["locations"] if l["match"] == "/api/"][0]
    assert api["upstream"] == "shop_app" and api["handler"] == "proxy_pass"
    assert {u["name"] for u in model["upstreams"]} == {"shop_app", "blog_app"}
    mm = to_mermaid(model)
    assert mm.startswith("flowchart LR") and "--> up_shop_app" in mm and "#lt;" not in mm.split("\n")[1]
    dot = to_dot(model)
    assert dot.startswith("digraph nginx {") and dot.rstrip().endswith("}")
    assert json.loads(to_json(model))["servers"]
