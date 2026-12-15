"""GDB/MI output parser.

Parses line-oriented MI output records into structured Python objects.
Only MI records are parsed; console/CLI text is treated as opaque stream
payload and is never interpreted for semantics.

Grammar (GDB/MI output):
    output         = ( out-of-band-record )* [ result-record ] "(gdb)"
    result-record  = [ token ] "^" result-class ( "," result )*
    exec-async     = [ token ] "*" async-class ( "," result )*
    status-async   = [ token ] "+" async-class ( "," result )*
    notify-async   = [ token ] "=" async-class ( "," result )*
    console-stream = "~" c-string
    target-stream  = "@" c-string
    log-stream     = "&" c-string
    result         = variable "=" value
    value          = const | tuple | list
    const          = c-string
    tuple          = "{}" | "{" result ( "," result )* "}"
    list           = "[]" | "[" value ( "," value )* "]"
                   | "[" result ( "," result )* "]"
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Optional


@dataclass
class MIRecord:
    """One parsed MI output record."""

    kind: str  # "result" | "exec" | "status" | "notify" | "console" | "target" | "log" | "prompt"
    token: Optional[int] = None
    cls: Optional[str] = None  # result/async class: done, running, error, stopped, ...
    results: dict[str, Any] = field(default_factory=dict)
    stream: Optional[str] = None  # decoded text for console/target/log records


class MIParseError(ValueError):
    pass


class _Parser:
    """Recursive-descent parser for a single MI output line."""

    def __init__(self, text: str):
        self.s = text
        self.i = 0

    def error(self, msg: str) -> MIParseError:
        return MIParseError(f"{msg} at pos {self.i} in {self.s!r}")

    def peek(self) -> str:
        return self.s[self.i] if self.i < len(self.s) else ""

    def next(self) -> str:
        ch = self.peek()
        if not ch:
            raise self.error("unexpected end of input")
        self.i += 1
        return ch

    def expect(self, ch: str) -> None:
        got = self.next()
        if got != ch:
            raise self.error(f"expected {ch!r}, got {got!r}")

    def parse_token(self) -> Optional[int]:
        start = self.i
        while self.peek().isdigit():
            self.i += 1
        if self.i == start:
            return None
        return int(self.s[start : self.i])

    def parse_cstring(self) -> str:
        self.expect('"')
        out: list[str] = []
        while True:
            ch = self.next()
            if ch == '"':
                return "".join(out)
            if ch == "\\":
                esc = self.next()
                if esc == "n":
                    out.append("\n")
                elif esc == "t":
                    out.append("\t")
                elif esc == "r":
                    out.append("\r")
                elif esc == "b":
                    out.append("\b")
                elif esc == "f":
                    out.append("\f")
                elif esc == "a":
                    out.append("\a")
                elif esc == "v":
                    out.append("\v")
                elif esc == "e":
                    out.append("\x1b")
                elif esc in ("\\", '"', "'"):
                    out.append(esc)
                elif esc in "01234567":  # octal escape, up to 3 digits total
                    digits = esc
                    for _ in range(2):
                        if self.peek() in "01234567":
                            digits += self.next()
                        else:
                            break
                    out.append(chr(int(digits, 8)))
                else:  # unknown escape (incl. 8/9 — not octal): keep the escaped char verbatim
                    out.append(esc)
            else:
                out.append(ch)

    def parse_variable(self) -> str:
        start = self.i
        while self.peek() and self.peek() not in "=,":
            self.i += 1
        var = self.s[start : self.i]
        if not var:
            raise self.error("empty variable name")
        return var

    def parse_value(self) -> Any:
        ch = self.peek()
        if ch == '"':
            return self.parse_cstring()
        if ch == "{":
            return self.parse_tuple()
        if ch == "[":
            return self.parse_list()
        raise self.error(f"expected value, got {ch!r}")

    def parse_tuple(self) -> dict[str, Any]:
        self.expect("{")
        out: dict[str, Any] = {}
        if self.peek() == "}":
            self.i += 1
            return out
        while True:
            var = self.parse_variable()
            self.expect("=")
            out[var] = self.parse_value()
            if self.peek() == ",":
                self.i += 1
                continue
            self.expect("}")
            return out

    def parse_list(self) -> Any:
        self.expect("[")
        if self.peek() == "]":
            self.i += 1
            return []
        # A list of results (k=v,...) becomes a dict; a list of values stays
        # a list. Mixed forms degrade to a list of values/dicts.
        items: list[Any] = []
        saw_result = False
        while True:
            if self._looks_like_result():
                var = self.parse_variable()
                self.expect("=")
                items.append((var, self.parse_value()))
                saw_result = True
            else:
                items.append(self.parse_value())
            if self.peek() == ",":
                self.i += 1
                continue
            self.expect("]")
            break
        if saw_result and all(isinstance(it, tuple) for it in items):
            # GDB emits e.g. breakpoints=[bkpt={...},bkpt={...}] — collapse
            # repeated keys into a list of the values.
            keys = {k for k, _ in items}
            if len(keys) == 1:
                return {keys.pop(): [v for _, v in items]}
            return dict(items)
        if saw_result:
            return [dict([it]) if isinstance(it, tuple) else it for it in items]
        return items

    def _looks_like_result(self) -> bool:
        # A result is `variable=value` where variable is a bare identifier:
        # stop scanning at any structural char; only '=' qualifies.
        j = self.i
        while j < len(self.s) and self.s[j] not in "=,]}{[\"":
            j += 1
        return j < len(self.s) and self.s[j] == "="

    def parse_results(self) -> dict[str, Any]:
        out: dict[str, Any] = {}
        while self.peek() == ",":
            self.i += 1
            var = self.parse_variable()
            self.expect("=")
            out[var] = self.parse_value()
        return out


def parse_record(line: str) -> Optional[MIRecord]:
    """Parse one line of MI output. Returns None for blank lines."""
    line = line.rstrip("\r\n")
    if not line:
        return None
    if line == "(gdb)":
        return MIRecord(kind="prompt")

    p = _Parser(line)
    token = p.parse_token()
    ch = p.peek()
    if ch in ("^", "*", "+", "="):
        p.i += 1
        start = p.i
        while p.peek() and p.peek() not in (",",):
            p.i += 1
        cls = p.s[start : p.i]
        results = p.parse_results()
        kind = {"^": "result", "*": "exec", "+": "status", "=": "notify"}[ch]
        return MIRecord(kind=kind, token=token, cls=cls, results=results)
    if ch in ("~", "@", "&"):
        p.i += 1
        text = p.parse_cstring()
        kind = {"~": "console", "@": "target", "&": "log"}[ch]
        return MIRecord(kind=kind, token=token, stream=text)

    # Anything else (stray CLI echo, banner) is treated as opaque log text.
    return MIRecord(kind="log", token=token, stream=line)
