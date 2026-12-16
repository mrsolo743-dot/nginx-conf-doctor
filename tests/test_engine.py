import json

import pytest

from nginx_conf_doctor.engine import ConfigError, load_config, run
from nginx_conf_doctor.parser import loads

from .conftest import check, full, rules_of

BAD = "server {\n    listen 80;\n    autoindex on;\n    client_max_body_size 0;\n}\n"


def test_findings_sorted_by_severity_then_location():
    fs = check("location /s { alias /x/; autoindex on; }\nclient_max_body_size 0;")
    sev = [f.severity for f in fs]
    assert sev == sorted(sev, key=lambda s: {"error": 0, "warning": 1, "info": 2}[s])


def test_context_line_is_attached():
    f = check(BAD, only=["autoindex-on"])[0]
    assert f.context == "autoindex on;" and f.line == 3


def test_disable_and_only():
    assert "autoindex-on" not in rules_of(run(loads(BAD), {"disable": ["autoindex-on"]}).findings)
    assert set(rules_of(run(loads(BAD), only=["autoindex-on"]).findings)) == {"autoindex-on"}
    assert "autoindex-on" not in rules_of(run(loads(BAD), extra_disable=["autoindex-on"]).findings)


def test_severity_override():
    fs = run(loads(BAD), {"severity": {"autoindex-on": "error"}}, only=["autoindex-on"]).findings
    assert fs[0].severity == "error"


def test_inline_ignore_counts_suppressed():
    text = "server {\n    autoindex on; # ncd-ignore autoindex-on\n}\n"
    r = run(loads(text), only=["autoindex-on"])
    assert r.findings == [] and r.suppressed == 1


def test_score_and_counts():
    r = run(loads(BAD))
    c = r.counts
    assert r.score == max(0, 100 - 10 * c["error"] - 4 * c["warning"] - c["info"])
    assert r.summary()["findings"] == len(r.findings)
    assert run(loads(full("server_tokens off; gzip on; gzip_types text/css;"))).score == 100


def test_exceeds_thresholds():
    r = run(loads(BAD), only=["autoindex-on"])  # одно предупреждение
    assert not r.exceeds("error") and r.exceeds("warning") and r.exceeds("info")
    assert not r.exceeds("never")


def test_parse_issue_becomes_finding_even_with_only():
    r = run(loads("server {\n listen 80\n}"), only=["syntax-error"])
    assert rules_of(r.findings) == ["syntax-error"]


def test_load_config_search_upwards(tmp_path):
    (tmp_path / ".nginx-conf-doctor.json").write_text(json.dumps({"disable": ["gzip-disabled"]}))
    sub = tmp_path / "a" / "b"
    sub.mkdir(parents=True)
    cfg = load_config(None, str(sub))
    assert cfg["disable"] == ["gzip-disabled"] and cfg["_path"].endswith(".nginx-conf-doctor.json")


@pytest.mark.parametrize("data,msg", [
    ({"disable": ["nope"]}, "неизвестное правило"),
    ({"severity": {"gzip-disabled": "fatal"}}, "уровень"),
    ({"colour": 1}, "неизвестные ключи"),
    ([1, 2], "JSON-объект"),
])
def test_load_config_validation(tmp_path, data, msg):
    p = tmp_path / "c.json"
    p.write_text(json.dumps(data))
    with pytest.raises(ConfigError) as e:
        load_config(str(p))
    assert msg in str(e.value)


def test_load_config_bad_json(tmp_path):
    p = tmp_path / "c.json"
    p.write_text("{oops")
    with pytest.raises(ConfigError):
        load_config(str(p))


def test_hsts_min_age_option():
    cfg = 'add_header Strict-Transport-Security "max-age=86400" always;'
    assert check(cfg, only=["hsts-short-max-age"])
    assert check(cfg, only=["hsts-short-max-age"], config={"hsts_min_age": 3600}) == []
