import os

from nginx_conf_doctor.parser import detect_context, dump, effective, load, loads


def test_tree_structure_and_parents():
    t = loads("http { server { listen 80; location / { root /a; } } }")
    assert t.context == "main"
    root = t.find("root")[0]
    assert root.context == "location"
    assert [a.name for a in root.ancestors()] == ["location", "server", "http", "#main"]
    assert t.servers()[0].first("listen").args == ["80"]


def test_context_detection_for_snippets():
    assert loads("server { listen 80; }").context == "http"
    assert loads("listen 80; location / {}").context == "server"
    assert loads("worker_processes 1; events {}").context == "main"
    assert detect_context([]) == "http"


def test_snippet_server_context_is_wrapped():
    t = loads("listen 443 ssl; server_name a.ru;")
    servers = t.servers()
    assert len(servers) == 1 and servers[0].virtual
    assert servers[0].first("server_name").args == ["a.ru"]


def test_explicit_context_override():
    t = loads("location / { }", context="server")
    assert t.find("location")[0].context == "server"


def test_missing_semicolon_before_brace():
    t = loads("server {\n    listen 80\n}\n")
    assert [i.rule for i in t.issues] == ["syntax-error"]
    assert t.issues[0].line == 2 and "пропущена ';'" in t.issues[0].message


def test_unclosed_block_and_extra_brace():
    t = loads("http {\n server {\n")
    assert any("не закрыт" in i.message for i in t.issues)
    t2 = loads("a 1;\n}\n")
    assert t2.issues[0].line == 2 and "лишняя" in t2.issues[0].message


def test_unterminated_directive_at_eof():
    t = loads("worker_processes 1")
    assert "не завершена" in t.issues[0].message


def test_lex_error_becomes_issue():
    t = loads('root "/x;\n')
    assert t.issues[0].rule == "syntax-error"


def test_include_glob_relative_to_main_file(tmp_path):
    (tmp_path / "conf.d").mkdir()
    (tmp_path / "conf.d" / "b.conf").write_text("server { server_name b; }\n")
    (tmp_path / "conf.d" / "a.conf").write_text("server { server_name a; }\n")
    main = tmp_path / "nginx.conf"
    main.write_text("events {}\nhttp {\n    include conf.d/*.conf;\n}\n")
    t = load(str(main))
    names = [s.first("server_name").args[0] for s in t.servers()]
    assert names == ["a", "b"]  # по алфавиту, как nginx
    assert set(t.files) == {"nginx.conf", "conf.d/a.conf", "conf.d/b.conf"}
    s = t.servers()[0]
    assert s.file == "conf.d/a.conf" and s.parent.name == "http"
    assert t.includes[0].matched == ["conf.d/a.conf", "conf.d/b.conf"]


def test_include_missing_file_and_standard_files(tmp_path):
    main = tmp_path / "nginx.conf"
    main.write_text("http {\n include mime.types;\n include sites/missing.conf;\n include none/*.conf;\n}\n")
    t = load(str(main))
    assert [(i.rule, i.line) for i in t.issues] == [("include-not-found", 3)]


def test_include_cycle(tmp_path):
    (tmp_path / "a.conf").write_text("include b.conf;\n")
    (tmp_path / "b.conf").write_text("include a.conf;\n")
    t = load(str(tmp_path / "a.conf"))
    assert any(i.rule == "include-cycle" for i in t.issues)


def test_prefix_option(tmp_path):
    (tmp_path / "conf").mkdir()
    (tmp_path / "snip.conf").write_text("server_tokens off;\n")
    (tmp_path / "conf" / "nginx.conf").write_text("events {}\nhttp { include snip.conf; }\n")
    t = load(str(tmp_path / "conf" / "nginx.conf"), prefix=str(tmp_path))
    assert t.find("server_tokens")


def test_ignore_comments_same_line_and_previous_line():
    t = loads("a 1; # ncd-ignore rule-x\n# ncd-ignore: r1, r2\nb 2;\n# ncd-ignore\nc 3;\n")
    assert t.is_ignored("rule-x", "nginx.conf", 1)
    assert not t.is_ignored("other", "nginx.conf", 1)
    assert t.is_ignored("r2", "nginx.conf", 3)
    assert t.is_ignored("anything", "nginx.conf", 5)


def test_disable_file_comment():
    t = loads("# ncd-disable-file server-tokens\nserver_tokens on;\n")
    assert t.is_ignored("server-tokens", "nginx.conf", 2)
    assert not t.is_ignored("other", "nginx.conf", 2)


def test_effective_inheritance_stops_at_first_level():
    t = loads("http { add_header A 1; server { location /x { add_header B 2; } location /y {} } }")
    locs = t.find("location")
    x, where = effective(locs[0], "add_header")
    assert [h.args[0] for h in x] == ["B"] and where is locs[0]
    y, where = effective(locs[1], "add_header")
    assert [h.args[0] for h in y] == ["A"] and where.name == "http"


def test_dump_marks_included_files(tmp_path):
    (tmp_path / "s.conf").write_text("server { listen 80; }\n")
    main = tmp_path / "nginx.conf"
    main.write_text("events {}\nhttp { include s.conf; }\n")
    out = dump(load(str(main)))
    assert "# include s.conf;" in out and "# --- s.conf" in out and "listen 80;" in out


def test_quoting_in_text():
    t = loads('add_header X "a b";')
    assert t.find("add_header")[0].text() == 'add_header X "a b";'


def test_windows_paths_are_displayed_with_slashes(tmp_path):
    d = tmp_path / "sub"
    d.mkdir()
    (d / "x.conf").write_text("server {}\n")
    main = tmp_path / "nginx.conf"
    main.write_text(f"http {{ include {os.path.join('sub', 'x.conf')}; }}\n")
    t = load(str(main))
    assert "sub/x.conf" in t.files


def test_absolute_etc_nginx_include_is_mapped_to_config_dir(tmp_path):
    (tmp_path / "sites-enabled").mkdir()
    (tmp_path / "sites-enabled" / "default").write_text("server { listen 80; }\n")
    main = tmp_path / "nginx.conf"
    main.write_text("events {}\nhttp { include /etc/nginx/sites-enabled/*; include /etc/nginx/missing.conf; }\n")
    t = load(str(main))
    assert len(t.servers()) == 1 and t.servers()[0].file == "sites-enabled/default"
    assert [i.rule for i in t.issues] == ["include-not-found"]
