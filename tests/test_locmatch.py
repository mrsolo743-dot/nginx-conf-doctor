import pytest

from nginx_conf_doctor.locmatch import (find_location, match_url, normalize_uri, parse_listen,
                                        parse_location, select_server)
from nginx_conf_doctor.parser import loads

SERVER = """
server {
    listen 80;
    server_name example.com;
    root /srv/site;
    location = / { return 200 exact; }
    location / { try_files $uri =404; }
    location /images/ { root /srv/img; }
    location ^~ /static/ { alias /srv/static/; }
    location ~* \\.(png|jpg)$ { expires 30d; }
    location ~ ^/api/(?<ver>v\\d)/ { proxy_pass http://backend; }
    location /docs/ {
        location ~ \\.pdf$ { return 403; }
        location /docs/public/ { }
    }
    location @fallback { proxy_pass http://backend; }
}
"""


@pytest.fixture
def server():
    return loads(SERVER).servers()[0]


def loc_of(server, uri):
    m = find_location(server, uri, [])
    return (m.kind, " ".join(m.location.args) if m.location is not None else None)


def test_exact_wins(server):
    assert loc_of(server, "/") == ("exact", "= /")


def test_longest_prefix(server):
    assert loc_of(server, "/about") == ("prefix", "/")
    assert loc_of(server, "/images/logo.svg") == ("prefix", "/images/")


def test_regex_beats_prefix(server):
    assert loc_of(server, "/images/logo.png") == ("regex", "~* \\.(png|jpg)$")
    assert loc_of(server, "/IMAGES/A.JPG")[0] == "regex"  # ~* без учёта регистра


def test_caret_tilde_disables_regex(server):
    assert loc_of(server, "/static/logo.png") == ("prefix", "^~ /static/")


def test_regex_order_first_match(server):
    assert loc_of(server, "/api/v2/x.png") == ("regex", "~* \\.(png|jpg)$")


def test_pcre_named_group(server):
    m = find_location(server, "/api/v1/users", [])
    assert m.kind == "regex" and m.named == {"ver": "v1"}


def test_nested_locations(server):
    assert loc_of(server, "/docs/a.pdf") == ("regex", "~ \\.pdf$")
    assert loc_of(server, "/docs/public/x.html") == ("prefix", "/docs/public/")
    assert loc_of(server, "/docs/x.html") == ("prefix", "/docs/")


def test_named_location_is_never_matched(server):
    assert loc_of(server, "@fallback")[1] != "@fallback"


def test_trace_explains_choice(server):
    trace = []
    find_location(server, "/static/a.png", trace)
    assert any("^~" in t for t in trace)


@pytest.mark.parametrize("args,expected", [
    (["/x"], ("", "/x")), (["=", "/x"], ("=", "/x")), (["=/x"], ("=", "/x")),
    (["~*", "\\.png$"], ("~*", "\\.png$")), (["~*\\.png$"], ("~*", "\\.png$")),
    (["^~", "/s/"], ("^~", "/s/")), (["@named"], ("@", "@named")),
])
def test_parse_location(args, expected):
    t = loads("location " + " ".join(args) + " {}", context="server")
    spec = parse_location(t.find("location")[0])
    assert (spec.modifier, spec.pattern) == expected


@pytest.mark.parametrize("raw,expected", [
    ("/a//b", "/a/b"), ("/a/./b", "/a/b"), ("/a/b/../c", "/a/c"), ("/%2e%2e/etc", "/etc"),
    ("/x?y=1", "/x"), ("", "/"), ("/static../a", "/static../a"),
])
def test_normalize_uri(raw, expected):
    assert normalize_uri(raw) == expected


@pytest.mark.parametrize("arg,expected", [
    ("80", ("*", 80, False, False)), ("127.0.0.1:8080", ("127.0.0.1", 8080, False, False)),
    ("[::]:443", ("[::]", 443, False, False)), ("0.0.0.0:80", ("*", 80, False, False)), ("443 ssl default_server", ("*", 443, True, True)),
    ("localhost", ("localhost", 80, False, False)),
])
def test_parse_listen(arg, expected):
    t = loads(f"listen {arg};", context="server")
    l = parse_listen(t.find("listen")[0])
    assert (l.addr, l.port, l.default, l.ssl) == expected


SERVERS = """
server { listen 80; server_name first.ru; }
server { listen 80; server_name example.com www.example.com; }
server { listen 80; server_name *.example.com; }
server { listen 80; server_name *.api.example.com; }
server { listen 80; server_name mail.*; }
server { listen 80; server_name ~^(?<user>\\w+)\\.users\\.ru$; }
server { listen 80 default_server; server_name _; }
server { listen 443 ssl; server_name example.com; }
"""


@pytest.mark.parametrize("host,port,line", [
    ("example.com", 80, 3), ("www.example.com", 80, 3), ("a.example.com", 80, 4),
    ("x.api.example.com", 80, 5), ("mail.test.org", 80, 6), ("bob.users.ru", 80, 7),
    ("unknown.org", 80, 8), ("example.com", 443, 9),
])
def test_select_server(host, port, line):
    t = loads(SERVERS)
    assert select_server(t, host, port).server.line == line


def test_select_server_without_default_takes_first():
    t = loads("server { listen 80; server_name a; }\nserver { listen 80; server_name b; }")
    sm = select_server(t, "zzz", 80)
    assert sm.server.line == 1 and "default_server не задан" in sm.reason


def test_select_server_no_port():
    assert select_server(loads("server { listen 80; }"), "a", 8080).server is None


def test_match_url_static_alias_and_proxy():
    t = loads(SERVER)
    r = match_url(t, "http://example.com/static/css/a.css")
    assert r.handler == "статика" and r.details["file"] == "/srv/static/css/a.css"
    r = match_url(t, "http://example.com/images/x.svg")
    assert r.details["file"] == "/srv/img/images/x.svg"
    r = match_url(t, "example.com/api/v1/users")
    assert r.handler == "proxy_pass" and r.details["upstream_uri"] == "http://backend/api/v1/users"
    r = match_url(t, "/")
    assert r.handler == "return" and r.details["return"] == "200 exact"


def test_match_url_proxy_uri_replacement():
    t = loads("server { listen 80; location /app/ { proxy_pass http://b:8080/v2/; } }")
    r = match_url(t, "http://localhost/app/users?id=1")
    assert r.details["upstream_uri"] == "http://b:8080/v2/users"
    d = r.to_dict()
    assert d["location"]["line"] == 1 and d["match"] == "prefix"
