"""Lightweight Solidity structure parser (stdlib only, regex + brace matching).

Not a compiler: it is deliberately conservative and exists so detectors and test generators can
reason about contracts / functions / modifiers / state variables. Comments and string contents are
blanked (same length, newlines kept) so offsets and line numbers stay accurate.
"""
from __future__ import annotations

import bisect
import re
from dataclasses import dataclass, field


def blank_comments_strings(src: str) -> str:
    out, i, n = [], 0, len(src)
    while i < n:
        if src.startswith("//", i):
            j = src.find("\n", i)
            j = n if j == -1 else j
            out.append(" " * (j - i))
            i = j
        elif src.startswith("/*", i):
            j = src.find("*/", i + 2)
            j = n if j == -1 else j + 2
            out.append("".join(ch if ch == "\n" else " " for ch in src[i:j]))
            i = j
        elif src[i] in "\"'":
            q, j = src[i], i + 1
            while j < n and src[j] != q and src[j] != "\n":
                j += 2 if src[j] == "\\" else 1
            j = min(j, n)
            closed = j < n and src[j] == q
            if closed:
                j += 1
            seg_len = j - i
            out.append(q + " " * (seg_len - 2) + q if closed and seg_len >= 2 else " " * seg_len)
            i = j
        else:
            out.append(src[i])
            i += 1
    return "".join(out)


def _match(text: str, open_idx: int, o: str, c: str) -> int:
    depth = 0
    for k in range(open_idx, len(text)):
        if text[k] == o:
            depth += 1
        elif text[k] == c:
            depth -= 1
            if depth == 0:
                return k
    return -1


_KEYWORDS = {"public", "external", "internal", "private", "view", "pure", "payable", "virtual", "constant"}
_CONTRACT_RE = re.compile(r"\b(abstract\s+contract|contract|interface|library)\s+(\w+)\b[^{;]*\{")
_FUNC_RE = re.compile(r"\b(?:function\s+(\w+)|(constructor)|(receive)|(fallback))\s*\(")
_STATE_RE = re.compile(
    r"\b(?:mapping\s*\([^;]*?\)|[\w\.]+(?:\[\d*\])*)\s+(?:(?:public|private|internal|constant|immutable)\s+)*"
    r"(\w+)\s*(?:=[^;]*)?;")


@dataclass
class Function:
    name: str
    params: str
    header: str
    visibility: str
    mutability: str
    modifiers: list[str]
    body: str | None
    body_start: int          # absolute offset in parsed text (or -1)
    start: int
    line: int


@dataclass
class Contract:
    name: str
    kind: str                # contract | abstract | interface | library
    line: int
    functions: list[Function] = field(default_factory=list)
    state_vars: set[str] = field(default_factory=set)

    @property
    def deployable(self) -> bool:
        return self.kind == "contract"


class Parsed:
    def __init__(self, raw: str):
        self.raw = raw
        self.text = blank_comments_strings(raw)
        self._nl = [m.start() for m in re.finditer("\n", self.text)]
        self.contracts = self._parse()

    def line_of(self, offset: int) -> int:
        return bisect.bisect_right(self._nl, offset - 1) + 1

    def _parse(self) -> list[Contract]:
        res, pos, t = [], 0, self.text
        while (m := _CONTRACT_RE.search(t, pos)):
            open_i = m.end() - 1
            end = _match(t, open_i, "{", "}")
            if end == -1:
                break
            kind = "abstract" if m.group(1).startswith("abstract") else m.group(1)
            c = Contract(m.group(2), kind, self.line_of(m.start()))
            self._parse_body(c, open_i + 1, end)
            res.append(c)
            pos = end + 1
        return res

    def _parse_body(self, c: Contract, start: int, end: int) -> None:
        t, pos = self.text, start
        blanked = list(t[start:end])
        while (m := _FUNC_RE.search(t, pos, end)):
            name = m.group(1) or m.group(2) or m.group(3) or m.group(4)
            p_open = m.end() - 1
            p_close = _match(t, p_open, "(", ")")
            if p_close == -1:
                break
            hm = re.search(r"[{;]", t[p_close:end])
            if not hm:
                break
            h_end = p_close + hm.start()
            header = t[p_close + 1:h_end]
            body, b_start, fn_end = None, -1, h_end
            if t[h_end] == "{":
                b_close = _match(t, h_end, "{", "}")
                if b_close == -1:
                    break
                body, b_start, fn_end = t[h_end + 1:b_close], h_end + 1, b_close
            h = re.sub(r"returns\s*\([^)]*\)", " ", header)
            h = re.sub(r"override\s*(\([^)]*\))?", " ", h)
            toks = [x.split("(")[0].strip() for x in re.findall(r"\b[A-Za-z_]\w*(?:\s*\([^)]*\))?", h)]
            vis = next((w for w in ("public", "external", "internal", "private") if re.search(rf"\b{w}\b", h)), "")
            mut = next((w for w in ("view", "pure", "payable") if re.search(rf"\b{w}\b", h)), "nonpayable")
            c.functions.append(Function(name, t[p_open + 1:p_close].strip(), header.strip(), vis, mut,
                                        [x for x in toks if x not in _KEYWORDS], body, b_start,
                                        m.start(), self.line_of(m.start())))
            for k in range(m.start() - start, fn_end - start + 1):
                if 0 <= k < len(blanked) and blanked[k] != "\n":
                    blanked[k] = " "
            pos = fn_end + 1
        c.state_vars = set(_STATE_RE.findall("".join(blanked)))


def split_params(params: str) -> list[str] | None:
    """Top-level comma split; None if the list contains tuples (unsupported)."""
    if not params.strip():
        return []
    if "(" in params:
        return None
    return [p.strip() for p in params.split(",")]
