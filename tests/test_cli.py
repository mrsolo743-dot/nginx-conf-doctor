import json

import pytest

from nginx_conf_doctor import __version__
from nginx_conf_doctor.cli import main


def run_cli(capsys, *args):
    code = main(list(args))
    out = capsys.readouterr()
    return code, out.out, out.err


def test_version(capsys):
    with pytest.raises(SystemExit):
        main(["--version"])
    assert __version__ in capsys.readouterr().out


def test_no_command_prints_help(capsys):
    code, out, _ = run_cli(capsys)
    assert code == 2 and "check" in out


def test_check_before_fails_after_passes(capsys, demo_dir):
    code, out, _ = run_cli(capsys, "check", str(demo_dir / "before" / "nginx.conf"))
    assert code == 1 and "alias-traversal" in out
    code, out, _ = run_cli(capsys, "check", str(demo_dir / "after"))  # папка → nginx.conf
    assert code == 0 and "Проблем не найдено" in out


def test_fail_on_and_min_score(capsys, tmp_path):
    p = tmp_path / "site.conf"
    p.write_text("server {\n    listen 80;\n    client_max_body_size 0;\n}\n")
    assert run_cli(capsys, "check", str(p))[0] == 0
    assert run_cli(capsys, "check", str(p), "--fail-on", "warning")[0] == 1
    assert run_cli(capsys, "check", str(p), "--fail-on", "never", "--min-score", "99")[0] == 1
    assert run_cli(capsys, "check", str(p), "--min-score", "50")[0] == 0


def test_check_output_file_and_formats(capsys, demo_dir, tmp_path):
    out_file = tmp_path / "r" / "report.html"
    code, _, err = run_cli(capsys, "check", str(demo_dir / "before"), "-f", "html", "-o", str(out_file))
    assert code == 1 and out_file.read_text(encoding="utf-8").startswith("<!DOCTYPE html>")
    assert "оценка" in err
    code, out, _ = run_cli(capsys, "check", str(demo_dir / "before"), "-f", "json", "--fail-on", "never")
    assert code == 0 and json.loads(out)["summary"]["score"] == 0


def test_check_disable_only_and_unknown_rule(capsys, demo_dir):
    code, out, _ = run_cli(capsys, "check", str(demo_dir / "before"), "--only", "alias-traversal,autoindex-on",
                           "-f", "json")
    rules = {f["rule"] for f in json.loads(out)["findings"]}
    assert rules == {"alias-traversal", "autoindex-on"}
    code, _, err = run_cli(capsys, "check", str(demo_dir / "before"), "--disable", "nope")
    assert code == 2 and "неизвестное правило" in err


def test_check_missing_file(capsys, tmp_path):
    code, _, err = run_cli(capsys, "check", str(tmp_path / "nope.conf"))
    assert code == 2 and "не найден" in err
    code, _, err = run_cli(capsys, "check", str(tmp_path))
    assert code == 2 and "нет nginx.conf" in err


def test_config_file_is_used(capsys, tmp_path):
    (tmp_path / "s.conf").write_text("server { listen 80; client_max_body_size 0; }\n")
    (tmp_path / ".nginx-conf-doctor.json").write_text(json.dumps({"fail_on": "warning"}))
    assert run_cli(capsys, "check", str(tmp_path / "s.conf"))[0] == 1
    assert run_cli(capsys, "check", str(tmp_path / "s.conf"), "--no-config")[0] == 0
    (tmp_path / ".nginx-conf-doctor.json").write_text("{bad")
    code, _, err = run_cli(capsys, "check", str(tmp_path / "s.conf"))
    assert code == 2 and "не удалось прочитать" in err


def test_github_path_prefix_default(capsys, demo_dir, monkeypatch):
    monkeypatch.chdir(demo_dir)
    _, out, _ = run_cli(capsys, "check", "before/nginx.conf", "-f", "github")
    assert "file=before/conf.d/shop.conf" in out


def test_match_text_and_json(capsys, demo_dir):
    code, out, _ = run_cli(capsys, "match", str(demo_dir / "before"), "https://shop.example.com/v2/x", "--trace")
    assert code == 0 and "~ ^/v2/" in out and "ход выбора" in out
    code, out, _ = run_cli(capsys, "match", str(demo_dir / "before"), "http://x/", "-f", "json")
    data = json.loads(out)
    assert data[0]["server"]["file"] == "conf.d/blog.conf"
    code, out, _ = run_cli(capsys, "match", str(demo_dir / "before"), "http://x:9999/")
    assert code == 1 and "нет server" in out


def test_graph_and_dump(capsys, demo_dir, tmp_path):
    code, out, _ = run_cli(capsys, "graph", str(demo_dir / "after"))
    assert code == 0 and out.startswith("flowchart LR")
    code, out, _ = run_cli(capsys, "graph", str(demo_dir / "after"), "-f", "dot")
    assert out.startswith("digraph")
    code, out, _ = run_cli(capsys, "dump", str(demo_dir / "after"))
    assert code == 0 and "# --- conf.d/shop.conf" in out
    code, out, _ = run_cli(capsys, "dump", str(demo_dir / "after"), "--json")
    assert json.loads(out)["context"] == "main"
    bad = tmp_path / "bad.conf"
    bad.write_text("server {\n")
    assert run_cli(capsys, "dump", str(bad))[0] == 1


def test_rules_and_explain(capsys):
    code, out, _ = run_cli(capsys, "rules")
    assert code == 0 and "alias-traversal" in out and "Всего правил" in out
    _, out, _ = run_cli(capsys, "rules", "-f", "json")
    assert len(json.loads(out)) >= 45
    _, out, _ = run_cli(capsys, "rules", "-f", "markdown")
    assert out.startswith("| Правило")
    code, out, _ = run_cli(capsys, "explain", "hsts-missing")
    assert code == 0 and "Strict-Transport-Security" in out and "ncd-ignore hsts-missing" in out
    code, _, err = run_cli(capsys, "explain", "hsts-mising")
    assert code == 2 and "hsts-missing" in err


def test_demo_and_init(capsys, tmp_path):
    target = tmp_path / "d"
    code, out, _ = run_cli(capsys, "demo", str(target))
    assert code == 0 and (target / "before" / "nginx.conf").exists() and (target / "after" / "snippets").is_dir()
    assert run_cli(capsys, "demo", str(target))[0] == 2
    assert run_cli(capsys, "demo", str(target), "--force")[0] == 0
    code, _, _ = run_cli(capsys, "init", str(tmp_path))
    data = json.loads((tmp_path / ".nginx-conf-doctor.json").read_text(encoding="utf-8"))
    assert code == 0 and data["fail_on"] == "error"
    assert run_cli(capsys, "init", str(tmp_path))[0] == 2


def test_module_entry_point():
    import subprocess
    import sys
    r = subprocess.run([sys.executable, "-m", "nginx_conf_doctor", "rules", "-f", "json"],
                       capture_output=True, text=True, encoding="utf-8")
    assert r.returncode == 0 and json.loads(r.stdout)
