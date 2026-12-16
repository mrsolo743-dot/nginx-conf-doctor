"""Лексер конфигурации nginx.

Разбивает текст на токены с номерами строк и столбцов. Повторяет правила
nginx (ngx_conf_read_token): пробелы разделяют слова, ``;`` завершает
директиву, ``{``/``}`` открывают и закрывают блок, ``#`` в начале слова —
комментарий до конца строки, строки в кавычках поддерживают ``\\``-экранирование,
а ``${var}`` внутри слова не считается блоком.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Iterator, List


class LexError(Exception):
    """Ошибка разбора с позицией."""

    def __init__(self, message: str, line: int, col: int) -> None:
        super().__init__(message)
        self.message = message
        self.line = line
        self.col = col


@dataclass(frozen=True)
class Token:
    kind: str  # "word" | ";" | "{" | "}" | "comment"
    value: str
    line: int
    col: int
    quoted: bool = False


_SPECIAL = {";", "{", "}"}


def tokenize(text: str) -> List[Token]:
    return list(iter_tokens(text))


def iter_tokens(text: str) -> Iterator[Token]:
    i = 0
    n = len(text)
    line = 1
    col = 1

    def advance(ch: str) -> None:
        nonlocal line, col
        if ch == "\n":
            line += 1
            col = 1
        else:
            col += 1

    while i < n:
        ch = text[i]
        if ch in " \t\r\n":
            advance(ch)
            i += 1
            continue
        if ch == "#":
            start_line, start_col = line, col
            j = text.find("\n", i)
            if j == -1:
                j = n
            value = text[i + 1:j]
            col += j - i
            i = j
            yield Token("comment", value.strip(), start_line, start_col)
            continue
        if ch in _SPECIAL:
            yield Token(ch, ch, line, col)
            advance(ch)
            i += 1
            continue
        if ch in "\"'":
            quote = ch
            start_line, start_col = line, col
            advance(ch)
            i += 1
            buf = []
            closed = False
            while i < n:
                c = text[i]
                if c == "\\" and i + 1 < n:
                    nxt = text[i + 1]
                    # nginx снимает экранирование только с кавычек, \ и пробельных
                    if nxt in (quote, "\\"):
                        buf.append(nxt)
                    elif nxt == "n":
                        buf.append("\n")
                    elif nxt == "t":
                        buf.append("\t")
                    elif nxt == "r":
                        buf.append("\r")
                    else:
                        buf.append(c + nxt)
                    advance(c)
                    advance(nxt)
                    i += 2
                    continue
                if c == quote:
                    advance(c)
                    i += 1
                    closed = True
                    break
                buf.append(c)
                advance(c)
                i += 1
            if not closed:
                raise LexError("незакрытая кавычка", start_line, start_col)
            if i < n and text[i] not in " \t\r\n;{}":
                raise LexError(
                    "после закрывающей кавычки ожидается пробел, ';' или '{'",
                    line, col,
                )
            yield Token("word", "".join(buf), start_line, start_col, quoted=True)
            continue
        # обычное слово
        start_line, start_col = line, col
        buf = []
        while i < n:
            c = text[i]
            if c in " \t\r\n;":
                break
            if c == "{":
                if buf and buf[-1] == "$":
                    # ${var}
                    j = text.find("}", i)
                    if j == -1:
                        raise LexError("незакрытая переменная ${", line, col)
                    chunk = text[i:j + 1]
                    buf.append(chunk)
                    for c2 in chunk:
                        advance(c2)
                    i = j + 1
                    continue
                break
            if c == "}":
                break
            if c == "\\" and i + 1 < n:
                buf.append(c + text[i + 1])
                advance(c)
                advance(text[i + 1])
                i += 2
                continue
            buf.append(c)
            advance(c)
            i += 1
        yield Token("word", "".join(buf), start_line, start_col)
