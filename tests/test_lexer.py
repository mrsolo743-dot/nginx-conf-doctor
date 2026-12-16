import pytest

from nginx_conf_doctor.lexer import LexError, tokenize


def kinds(text):
    return [(t.kind, t.value) for t in tokenize(text)]


def test_simple_directive_and_block():
    assert kinds("server { listen 80; }") == [
        ("word", "server"), ("{", "{"), ("word", "listen"), ("word", "80"), (";", ";"), ("}", "}")]


def test_line_and_column_tracking():
    toks = tokenize("a 1;\n  b 2;")
    b = [t for t in toks if t.value == "b"][0]
    assert (b.line, b.col) == (2, 3)


def test_comments_are_tokens_and_hash_inside_word_is_not_comment():
    toks = tokenize("set $a x#y; # comment here\n")
    assert ("word", "x#y") in [(t.kind, t.value) for t in toks]
    c = [t for t in toks if t.kind == "comment"][0]
    assert c.value == "comment here" and c.line == 1


def test_quoted_strings_with_escapes_and_spaces():
    toks = tokenize('add_header X "a \\"b\\" c";')
    w = [t for t in toks if t.kind == "word"]
    assert w[2].value == 'a "b" c' and w[2].quoted


def test_single_quotes_and_semicolon_inside():
    toks = tokenize("log_format main '$a; $b {x}';")
    assert [t.value for t in toks if t.kind == "word"][2] == "$a; $b {x}"


def test_variable_braces_do_not_open_block():
    toks = tokenize("return 301 https://${host}$request_uri;")
    assert [t.kind for t in toks].count("{") == 0
    assert toks[2].value == "https://${host}$request_uri"


def test_brace_terminates_word():
    assert kinds("location /x{ }")[:3] == [("word", "location"), ("word", "/x"), ("{", "{")]


def test_unterminated_quote_raises_with_position():
    with pytest.raises(LexError) as e:
        tokenize('root "/var/www;\n')
    assert e.value.line == 1 and e.value.col == 6


def test_text_after_closing_quote_is_error():
    with pytest.raises(LexError):
        tokenize('root "/a"b;')


def test_crlf_line_endings():
    toks = tokenize("a 1;\r\nb 2;\r\n")
    assert [t.line for t in toks if t.value == "b"] == [2]
