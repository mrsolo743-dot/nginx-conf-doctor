from nginx_conf_doctor.engine import run
from nginx_conf_doctor.parser import load

EXPECTED_BEFORE = {
    "alias-traversal", "proxy-pass-uri-in-regex", "limit-zone-undefined", "undefined-upstream",
    "proxy-ssrf", "log-format-undefined", "ssl-weak-protocols", "ssl-weak-ciphers",
    "dotfiles-exposed", "client-max-body-unbounded", "autoindex-on", "add-header-inheritance",
    "upstream-keepalive-http10", "regex-location-unanchored", "php-fastcgi-unsafe",
    "proxy-pass-variable-no-resolver", "stub-status-public", "allow-deny-order", "if-is-evil",
    "server-tokens", "unknown-directive", "no-default-server", "proxy-missing-forwarded",
    "http-not-redirected", "missing-security-headers", "listen-http2-deprecated", "hsts-no-always",
    "hsts-short-max-age", "proxy-host-header", "rewrite-to-return", "worker-processes-fixed",
    "worker-connections-low", "gzip-disabled", "ssl-session-cache-missing", "limit-zone-unused",
}


def test_before_has_expected_findings(demo_dir):
    r = run(load(str(demo_dir / "before" / "nginx.conf")))
    assert {f.rule for f in r.findings} == EXPECTED_BEFORE
    assert r.counts["error"] == 8 and r.score == 0
    assert not r.tree.issues


def test_after_is_clean(demo_dir):
    r = run(load(str(demo_dir / "after" / "nginx.conf")))
    assert r.findings == [] and r.score == 100
    assert len(r.tree.files) == 4 and len(r.tree.servers()) == 5


def test_examples_folder_matches_generator():
    import os
    from nginx_conf_doctor.demo import AFTER, BEFORE
    root = os.path.join(os.path.dirname(os.path.dirname(__file__)), "examples")
    for variant, files in (("before", BEFORE), ("after", AFTER)):
        for rel, text in files.items():
            with open(os.path.join(root, variant, *rel.split("/")), encoding="utf-8") as fh:
                assert fh.read() == text, f"examples/{variant}/{rel} устарел — запустите demo examples --force"
