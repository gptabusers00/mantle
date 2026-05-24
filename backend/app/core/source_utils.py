"""Small Solidity helpers used by the static analyzer.

We do *not* implement a full Solidity parser. Many of the checks the analyzer
performs are precise enough to run as regular expressions over the source as
long as we first strip comments and string literals so that we never match
inside them.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from typing import List


_BLOCK_COMMENT = re.compile(r"/\*.*?\*/", re.DOTALL)
_LINE_COMMENT = re.compile(r"//[^\n]*")
_STRING_LITERAL = re.compile(r'"(?:\\.|[^"\\])*"')


def strip_comments_and_strings(source: str) -> str:
    """Return `source` with comments collapsed to spaces and string literals
    replaced with empty quotes. Crucially, newlines are preserved so that line
    numbers remain valid after stripping.
    """

    def _blank_keep_newlines(match: re.Match) -> str:
        s = match.group(0)
        # Keep newlines so downstream line-number math stays correct.
        return "".join(ch if ch == "\n" else " " for ch in s)

    no_blocks = _BLOCK_COMMENT.sub(_blank_keep_newlines, source)
    no_lines = _LINE_COMMENT.sub(lambda m: " " * len(m.group(0)), no_blocks)
    cleaned = _STRING_LITERAL.sub('""', no_lines)
    return cleaned


def sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


@dataclass
class FunctionSpan:
    name: str
    visibility: str
    modifiers: List[str]
    parameters: str
    returns: str
    start_line: int  # 1-indexed
    end_line: int    # 1-indexed (inclusive)
    body: str
    signature_line: str


_FUNC_RE = re.compile(
    r"function\s+(?P<name>[A-Za-z_][A-Za-z0-9_]*)\s*"
    r"\((?P<params>[^)]*)\)"
    r"(?P<modspec>[^{;]*)"
    r"(?P<brace>[{;])"
)


def find_function_spans(cleaned_source: str) -> List[FunctionSpan]:
    """Locate top-level function definitions in already-cleaned source.
    Returns FunctionSpan objects with line numbers based on the cleaned text
    (which preserves newlines from the original)."""

    spans: List[FunctionSpan] = []
    for m in _FUNC_RE.finditer(cleaned_source):
        if m.group("brace") == ";":
            continue  # interface / abstract declaration only
        start = m.start()
        # Walk the matching braces to find the function body end.
        depth = 0
        end = None
        i = m.end() - 1  # at the opening brace
        while i < len(cleaned_source):
            c = cleaned_source[i]
            if c == "{":
                depth += 1
            elif c == "}":
                depth -= 1
                if depth == 0:
                    end = i
                    break
            i += 1
        if end is None:
            continue
        start_line = cleaned_source.count("\n", 0, start) + 1
        end_line = cleaned_source.count("\n", 0, end) + 1
        modspec = m.group("modspec")
        visibility = "default"
        for vis in ("external", "public", "internal", "private"):
            if re.search(rf"\b{vis}\b", modspec):
                visibility = vis
                break
        modifiers = re.findall(
            r"\b(view|pure|payable|onlyOwner|nonReentrant|whenNotPaused|"
            r"onlyAdmin|onlyRole|only[A-Z][A-Za-z0-9_]*)\b",
            modspec,
        )
        returns_match = re.search(r"returns\s*\(([^)]*)\)", modspec)
        returns = returns_match.group(1).strip() if returns_match else ""
        spans.append(
            FunctionSpan(
                name=m.group("name"),
                visibility=visibility,
                modifiers=modifiers,
                parameters=m.group("params").strip(),
                returns=returns,
                start_line=start_line,
                end_line=end_line,
                body=cleaned_source[m.start():end + 1],
                signature_line=cleaned_source[start:m.end()],
            )
        )
    return spans


def function_at_line(spans: List[FunctionSpan], line: int) -> FunctionSpan | None:
    for s in spans:
        if s.start_line <= line <= s.end_line:
            return s
    return None


def snippet_for_lines(
    raw_source: str, lines: List[int], context: int = 1
) -> str:
    """Return a small code excerpt for the given 1-indexed line numbers, with
    line-number prefixes, padded with context lines."""

    if not lines:
        return ""
    raw_lines = raw_source.split("\n")
    lo = max(1, min(lines) - context)
    hi = min(len(raw_lines), max(lines) + context)
    width = len(str(hi))
    out: List[str] = []
    for ln in range(lo, hi + 1):
        marker = ">" if ln in lines else " "
        out.append(f"{marker} {str(ln).rjust(width)} | {raw_lines[ln - 1]}")
    return "\n".join(out)


def line_of_offset(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def contract_name(source: str) -> str:
    m = re.search(
        r"\bcontract\s+([A-Za-z_][A-Za-z0-9_]*)", strip_comments_and_strings(source)
    )
    return m.group(1) if m else "Contract"


def list_state_variables(cleaned_source: str) -> List[str]:
    """Best-effort list of contract-level state variable names. We look at the
    text *between* the contract opening brace and the first function/modifier
    declaration so we don't pick up locals."""

    m = re.search(r"\bcontract\s+[A-Za-z_]\w*\s*(?:is\s+[^\{]+)?\{", cleaned_source)
    if not m:
        return []
    start = m.end()
    # Find first function or modifier to bound the state-variable section.
    func_or_mod = re.search(
        r"\b(function|modifier|constructor)\b", cleaned_source[start:]
    )
    end = start + func_or_mod.start() if func_or_mod else len(cleaned_source)
    section = cleaned_source[start:end]
    pattern = re.compile(
        r"\b(?:uint256|uint\d*|int256|int\d*|bool|address(?:\s+payable)?|"
        r"bytes32|bytes\d*|string)\s+"
        r"(?:public|private|internal|external|constant|immutable|\s)*"
        r"\s+([A-Za-z_]\w*)\s*[;=]"
    )
    return [m.group(1) for m in pattern.finditer(section)]
