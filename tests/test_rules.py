"""Каждое правило: конфиг, на котором оно срабатывает, и исправленный, на котором — нет."""
import pytest

from nginx_conf_doctor.findings import REGISTRY
from nginx_conf_doctor.rules.tls import weak_ciphers

from .conftest import check, full

HTTPS_OK = """
    listen 443 ssl;
    server_name a.ru;
    ssl_certificate /c.crt;
    ssl_certificate_key /c.key;
"""

CASES = {
    "syntax-error": ("server {\n listen 80\n}", "server {\n listen 80;\n}"),
    "unknown-directive": ("server { server_token off; }", "server { server_tokens off; }"),
    "directive-context": (full("listen 80;"), full("server { listen 80; }")),
    "duplicate-directive": ("location / { root /a; root /b; }", "location / { root /a; }"),
    "deprecated-directive": ("server { listen 443; ssl on; }", "server { listen 443 ssl; }"),
    "server-tokens": (full("server_tokens on;"), full("server_tokens off;")),
    "autoindex-on": ("location /f/ { autoindex on; }",
                     "location /f/ { autoindex on; allow 10.0.0.0/8; deny all; }"),
    "alias-traversal": ("location /s { alias /srv/s/; }", "location /s/ { alias /srv/s/; }"),
    "dotfiles-exposed": ("server { root /srv; location / { } }",
                         "server { root /srv; location / { } location ~ /\\. { deny all; } }"),
    "allow-deny-order": ("location / { allow all; deny 1.2.3.4; }",
                         "location / { deny 1.2.3.4; allow all; }"),
    "client-max-body-unbounded": ("client_max_body_size 0;", "client_max_body_size 10m;"),
    "regex-location-unanchored": ("location ~ \\.php { fastcgi_pass unix:/s; }",
                                  "location ~ \\.php$ { fastcgi_pass unix:/s; }"),
    "php-fastcgi-unsafe": ("location ~ \\.php$ { fastcgi_pass unix:/s; }",
                           "location ~ \\.php$ { try_files $uri =404; fastcgi_pass unix:/s; }"),
    "missing-security-headers": (f"server {{ {HTTPS_OK} }}",
                                 f"server {{ {HTTPS_OK} add_header X-Content-Type-Options nosniff; "
                                 f"add_header Content-Security-Policy \"frame-ancestors 'none'\"; }}"),
    "stub-status-public": ("location /s { stub_status; }",
                           "location /s { stub_status; allow 127.0.0.1; deny all; }"),
    "ssl-weak-protocols": ("ssl_protocols TLSv1 TLSv1.2;", "ssl_protocols TLSv1.2 TLSv1.3;"),
    "ssl-weak-ciphers": ("ssl_ciphers 'ECDHE-RSA-AES128-GCM-SHA256:DES-CBC3-SHA';",
                         "ssl_ciphers 'ECDHE-RSA-AES128-GCM-SHA256:!3DES:!aNULL';"),
    "ssl-missing-certificate": ("server { listen 443 ssl; }", f"server {{ {HTTPS_OK} }}"),
    "hsts-missing": (f"server {{ {HTTPS_OK} }}",
                     f"server {{ {HTTPS_OK} add_header Strict-Transport-Security max-age=31536000 always; }}"),
    "hsts-short-max-age": ('add_header Strict-Transport-Security "max-age=600" always;',
                           'add_header Strict-Transport-Security "max-age=63072000" always;'),
    "hsts-no-always": ('add_header Strict-Transport-Security "max-age=63072000";',
                       'add_header Strict-Transport-Security "max-age=63072000" always;'),
    "http-not-redirected": (
        f"server {{ listen 80; server_name a.ru; root /srv; }} server {{ {HTTPS_OK} }}",
        f"server {{ listen 80; server_name a.ru; return 301 https://$host$request_uri; }} server {{ {HTTPS_OK} }}"),
    "listen-http2-deprecated": ("server { listen 443 ssl http2; }", "server { listen 443 ssl; http2 on; }"),
    "proxy-pass-variable-no-resolver": ("location / { proxy_pass http://$be; }",
                                        "location / { resolver 1.1.1.1; proxy_pass http://$be; }"),
    "proxy-host-header": ("proxy_set_header Host $http_host;", "proxy_set_header Host $host;"),
    "proxy-ssrf": ("location / { proxy_pass http://$arg_to/x; }", "location / { proxy_pass http://app$request_uri; }"),
    "proxy-pass-uri-in-regex": ("location ~ ^/a/ { proxy_pass http://app/b/; }",
                                "location ~ ^/a/ { proxy_pass http://app; }"),
    "undefined-upstream": (full("server { location / { proxy_pass http://bakend; } } upstream backend { server 1.2.3.4; }"),
                           full("server { location / { proxy_pass http://backend; } } upstream backend { server 1.2.3.4; }")),
    "upstream-empty": ("upstream a { keepalive 2; }", "upstream a { server 1.2.3.4; }"),
    "proxy-missing-forwarded": ("location / { proxy_pass http://a.ru; }",
                                "location / { proxy_set_header X-Real-IP $remote_addr; proxy_pass http://a.ru; }"),
    "duplicate-server-name": ("server { listen 80; server_name a.ru; } server { listen 80; server_name a.ru; }",
                              "server { listen 80; server_name a.ru; } server { listen 8080; server_name a.ru; }"),
    "duplicate-default-server": ("server { listen 80 default_server; } server { listen 80 default_server; }",
                                 "server { listen 80 default_server; } server { listen 80; }"),
    "no-default-server": (full("server { listen 80; server_name a; } server { listen 80; server_name b; }"),
                          full("server { listen 80 default_server; server_name a; } server { listen 80; server_name b; }")),
    "duplicate-location": ("server { location /a { } location ^~ /a { } }", "server { location /a { } location = /a { } }"),
    "rewrite-to-return": ("rewrite ^(.*)$ https://b.ru$1 permanent;", "return 301 https://b.ru$request_uri;"),
    "root-in-location": ("server { location / { root /srv; } location /a { root /srv; } }",
                         "server { root /srv; location / { } location /a { } }"),
    "add-header-inheritance": ("server { add_header A 1; location / { add_header B 2; } }",
                               "server { add_header A 1; location / { add_header A 1; add_header B 2; } }"),
    "proxy-header-inheritance": ("server { proxy_set_header X-Real-IP $remote_addr; location / { proxy_set_header Host $host; } }",
                                 "server { proxy_set_header X-Real-IP $remote_addr; proxy_set_header Host $host; location / { } }"),
    "if-is-evil": ("location / { if ($x) { add_header A 1; } }", "location / { if ($x) { return 403; } }"),
    "limit-zone-undefined": (full("server { location / { limit_req zone=x; } }"),
                             full("limit_req_zone $binary_remote_addr zone=x:1m rate=1r/s;\n"
                                  "server { location / { limit_req zone=x; } }")),
    "limit-zone-unused": (full("limit_conn_zone $binary_remote_addr zone=c:1m;"),
                          full("limit_conn_zone $binary_remote_addr zone=c:1m; server { limit_conn c 10; }")),
    "log-format-undefined": (full("access_log /l.log mian;"), full("log_format mian '$x'; access_log /l.log mian;")),
    "gzip-disabled": (full(""), full("gzip on; gzip_types text/css;")),
    "worker-processes-fixed": ("worker_processes 4; events {}", "worker_processes auto; events {}"),
    "worker-connections-low": ("events { worker_connections 100; }", "events { worker_connections 4096; }"),
    "upstream-no-keepalive": ("upstream u { server 1.2.3.4; } server { location / { proxy_pass http://u; } }",
                              "upstream u { server 1.2.3.4; keepalive 8; } server { location / { proxy_pass http://u; } }"),
    "upstream-keepalive-http10": (
        "upstream u { server a; keepalive 8; } server { location / { proxy_pass http://u; } }",
        "upstream u { server a; keepalive 8; } server { location / { proxy_http_version 1.1; "
        "proxy_set_header Connection \"\"; proxy_pass http://u; } }"),
    "ssl-session-cache-missing": (full(f"server {{ {HTTPS_OK} }}"),
                                  full(f"ssl_session_cache shared:SSL:10m; server {{ {HTTPS_OK} }}")),
}

PARSER_ONLY = {"include-not-found", "include-cycle"}


def test_every_rule_has_a_case():
    assert set(CASES) | PARSER_ONLY == set(REGISTRY)


@pytest.mark.parametrize("rule", sorted(CASES))
def test_rule_triggers_on_bad_config(rule):
    bad, _ = CASES[rule]
    found = [f for f in check(bad, only=[rule]) if f.rule == rule]
    assert found, f"{rule} не сработало"
    f = found[0]
    assert f.severity == REGISTRY[rule].severity and f.message and f.line >= 1


@pytest.mark.parametrize("rule", sorted(CASES))
def test_rule_silent_on_good_config(rule):
    _, good = CASES[rule]
    assert [f for f in check(good, only=[rule]) if f.rule == rule] == []


@pytest.mark.parametrize("rule", sorted(REGISTRY))
def test_rule_metadata_complete(rule):
    r = REGISTRY[rule]
    assert r.title and r.description and r.fix and r.severity in ("error", "warning", "info")


def test_unknown_directive_suggestion_and_extra():
    f = check("server { server_token off; }", only=["unknown-directive"])[0]
    assert "server_tokens" in f.message
    assert check("server { my_module on; }", only=["unknown-directive"],
                 config={"extra_directives": ["my_module"]}) == []


def test_unknown_directive_ignores_data_blocks():
    assert check("types { text/html html; } map $a $b { default 0; x 1; }",
                 only=["unknown-directive"]) == []


def test_add_header_inheritance_lists_lost_headers():
    f = check("server { add_header Strict-Transport-Security x; add_header X-A 1;\n"
              " location / { add_header X-B 1; } }", only=["add-header-inheritance"])[0]
    assert "Strict-Transport-Security" in f.message and "X-A" in f.message


def test_include_with_same_headers_fixes_inheritance(tmp_path):
    from nginx_conf_doctor.engine import run
    from nginx_conf_doctor.parser import load
    (tmp_path / "h.conf").write_text("add_header A 1;\n")
    (tmp_path / "s.conf").write_text("server { include h.conf; location / { include h.conf; add_header B 2; } }\n")
    t = load(str(tmp_path / "s.conf"))
    assert run(t, only=["add-header-inheritance"]).findings == []


def test_dotfiles_skipped_for_proxy_only_server():
    assert check("server { location / { proxy_pass http://a.ru; } }", only=["dotfiles-exposed"]) == []


def test_dotfiles_skipped_for_redirect_server():
    assert check("server { root /x; return 301 https://a.ru; }", only=["dotfiles-exposed"]) == []


@pytest.mark.parametrize("spec,weak", [
    ("HIGH:!aNULL:!MD5", []),
    ("ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-CHACHA20-POLY1305", []),
    ("ALL:!aNULL", ["ALL"]),
    ("RC4-SHA:EXP-DES-CBC-SHA", ["RC4-SHA", "EXP-DES-CBC-SHA"]),
    ("kEDH+AESGCM:DHE-RSA-DES-CBC3-SHA", ["DHE-RSA-DES-CBC3-SHA"]),
    ("ECDHE-RSA-CAMELLIA256-SHA384", []),
])
def test_weak_ciphers(spec, weak):
    assert weak_ciphers(spec) == weak


def test_proxy_ssrf_ignores_path_variables():
    assert check("location / { proxy_pass http://app/$arg_x; }", only=["proxy-ssrf"]) == []


def test_proxy_resolver_not_needed_for_upstream_name():
    cfg = "upstream app { server a; } server { location / { proxy_pass http://app$request_uri; } }"
    assert check(cfg, only=["proxy-pass-variable-no-resolver"]) == []


def test_proxy_resolver_inherited_from_http():
    cfg = full("resolver 8.8.8.8; server { location / { proxy_pass http://$x; } }")
    assert check(cfg, only=["proxy-pass-variable-no-resolver"]) == []


def test_proxy_missing_forwarded_skips_proxy_params_include():
    assert check("location / { include proxy_params; proxy_pass http://a.ru; }",
                 only=["proxy-missing-forwarded"]) == []


def test_http_not_redirected_with_location_redirect():
    cfg = (f"server {{ listen 80; server_name a.ru; location / {{ return 301 https://a.ru$request_uri; }} }}"
           f" server {{ {HTTPS_OK} }}")
    assert check(cfg, only=["http-not-redirected"]) == []


def test_ssl_reject_handshake_server_needs_no_cert():
    cfg = "server { listen 443 ssl default_server; ssl_reject_handshake on; return 444; }"
    assert check(cfg, only=["ssl-missing-certificate", "hsts-missing"]) == []


def test_if_is_evil_allows_rewrite_last():
    assert check("location / { if ($a) { rewrite ^ /x last; set $b 1; } }", only=["if-is-evil"]) == []
    assert check("location / { if ($a) { rewrite ^ /x; } }", only=["if-is-evil"])


def test_global_rules_skip_snippets():
    # фрагмент без контекста main: не знаем про log_format/зоны/upstream из главного конфига
    cfg = "server { access_log /a.log main; limit_req zone=z; location / { proxy_pass http://app; } }"
    assert check(cfg, only=["log-format-undefined", "limit-zone-undefined", "undefined-upstream"]) == []


def test_directive_context_server_inside_upstream_ok():
    assert check(full("upstream a { server 1.2.3.4:80; }"), only=["directive-context"]) == []


def test_duplicate_directive_reports_second():
    f = check("location / {\n root /a;\n root /b;\n}", only=["duplicate-directive"])[0]
    assert f.line == 3 and "строка 2" in f.message


def test_unanchored_regex_without_handler_is_fine():
    # location ~ /\.ht { deny all; } — неякорный шаблон тут как раз нужен
    assert check("location ~ /\\.ht { deny all; }", only=["regex-location-unanchored"]) == []


def test_ipv4_and_ipv6_default_servers_do_not_conflict():
    cfg = "server { listen 80 default_server; listen [::]:80 default_server; }"
    assert check(cfg, only=["duplicate-default-server"]) == []
