"""OS-agnostic text-parsing helpers that drivers compose.

Switch CLIs print three recurring shapes, and these cover them:

* fixed-width tables with a header row (``parse_fixed_table``),
* ``Key : value`` blocks (``parse_kv``, ``split_blocks``),
* free text where a row regex is the most robust tool (``parse_regex_rows``).

All helpers are pure and forgiving: unparseable lines are skipped, never
raised on. A driver that gets zero items back from non-empty output should
hand the raw text to the caller instead (the tool layer does this
automatically) so a parser miss never reads as "nothing configured".
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Sequence
from contextlib import suppress
from typing import Any

_SEP_RE = re.compile(r"^\s*[-=+ ]{3,}\s*$")


def snake(name: str) -> str:
    """``'Hardware Addr'`` -> ``'hardware_addr'``; ``'Age (min)'`` -> ``'age_min'``."""
    s = re.sub(r"[^0-9A-Za-z]+", "_", name.strip()).strip("_").lower()
    return s or "field"


def parse_fixed_table(
    text: str,
    columns: Sequence[str],
    *,
    keys: Sequence[str] | None = None,
    required: int | None = None,
    stop_re: re.Pattern[str] | None = None,
) -> list[dict[str, str]]:
    """Parse a fixed-width table whose header line contains ``columns``.

    Column boundaries come from where each header label starts. Columns not
    present in the header (e.g. an optional ``Description``) are dropped. A
    boundary that would split a word is nudged left to the previous space, so
    values a little wider than their header still parse.

    ``required`` = minimum number of leading columns that must be non-empty
    for a row to count (default: the first column).
    """
    lines = text.splitlines()
    header_idx = -1
    positions: list[tuple[int, str]] = []
    for i, line in enumerate(lines):
        found: list[tuple[int, str]] = []
        cursor = 0
        for j, col in enumerate(columns):
            pos = _find_word(line, col, cursor)
            if pos < 0:
                continue
            found.append((pos, keys[j] if keys else snake(col)))
            cursor = pos + len(col)
        # Header = first line that contains the first column and at least half.
        if (
            found
            and found[0][1] == (keys[0] if keys else snake(columns[0]))
            and len(found) >= max(2, len(columns) // 2)
        ):
            header_idx, positions = i, found
            break
    if header_idx < 0:
        return []

    need = required if required is not None else 1
    rows: list[dict[str, str]] = []
    for line in lines[header_idx + 1 :]:
        if stop_re is not None and stop_re.search(line):
            break
        if not line.strip() or _SEP_RE.match(line):
            continue
        starts = [_nudge(line, p) for p, _ in positions]
        row: dict[str, str] = {}
        for k, (start, (_, key)) in enumerate(zip(starts, positions, strict=True)):
            end = starts[k + 1] if k + 1 < len(starts) else len(line)
            row[key] = line[start:end].strip() if start < len(line) else ""
        first_keys = [key for _, key in positions[:need]]
        if all(row.get(key) for key in first_keys):
            rows.append(row)
    return rows


def _find_word(line: str, word: str, start: int) -> int:
    m = re.search(rf"(?<![\w-]){re.escape(word)}(?![\w-])", line[start:])
    return start + m.start() if m else -1


def _nudge(line: str, pos: int) -> int:
    """Move a boundary left until it doesn't split a word."""
    if pos <= 0 or pos >= len(line):
        return pos
    p = pos
    while p > 0 and not line[p - 1].isspace() and not line[p].isspace():
        p -= 1
    return p


def parse_kv(text: str, *, sep: str = ":") -> dict[str, str]:
    """``Key : value`` lines -> ``{"key": "value"}`` (first occurrence wins)."""
    out: dict[str, str] = {}
    for line in text.splitlines():
        if sep not in line:
            continue
        key, _, value = line.partition(sep)
        k = snake(key)
        if not key.strip() or k in out or len(key.strip()) > 48:
            continue
        out[k] = value.strip()
    return out


def split_blocks(text: str, start_re: re.Pattern[str]) -> list[tuple[re.Match[str], str]]:
    """Split ``text`` into blocks, each starting at a line matching ``start_re``."""
    blocks: list[tuple[re.Match[str], str]] = []
    current: re.Match[str] | None = None
    buf: list[str] = []
    for line in text.splitlines():
        m = start_re.search(line)
        if m:
            if current is not None:
                blocks.append((current, "\n".join(buf)))
            current, buf = m, []
            continue
        if current is not None:
            buf.append(line)
    if current is not None:
        blocks.append((current, "\n".join(buf)))
    return blocks


def parse_regex_rows(
    text: str, row_re: re.Pattern[str], *, convert: dict[str, Any] | None = None
) -> list[dict[str, Any]]:
    """Each line matching ``row_re`` -> its named groups (optionally converted)."""
    rows: list[dict[str, Any]] = []
    for line in text.splitlines():
        m = row_re.search(line)
        if not m:
            continue
        row: dict[str, Any] = {
            k: (v.strip() if isinstance(v, str) else v) for k, v in m.groupdict().items()
        }
        for key, fn in (convert or {}).items():
            if row.get(key) not in (None, ""):
                with suppress(TypeError, ValueError):
                    row[key] = fn(row[key])
        rows.append(row)
    return rows


def to_number(value: str) -> int | float | str:
    try:
        return int(value)
    except ValueError:
        try:
            return float(value)
        except ValueError:
            return value


def nonempty_lines(text: str) -> list[str]:
    return [ln.rstrip() for ln in text.splitlines() if ln.strip()]


def filter_lines(lines: Iterable[str], needle: str | None) -> list[str]:
    if not needle:
        return list(lines)
    n = needle.casefold()
    return [ln for ln in lines if n in ln.casefold()]


__all__ = [
    "filter_lines",
    "nonempty_lines",
    "parse_fixed_table",
    "parse_kv",
    "parse_regex_rows",
    "snake",
    "split_blocks",
    "to_number",
]
