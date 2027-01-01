"""Text typed in the search of a list: its words, and the filter that finds them.

``scan base`` finds what contains one of the words, or both; ``"scan base"`` only what contains
this exact text.
"""

import re
from collections.abc import Collection, Iterable
from typing import Any

from sqlalchemy import ColumnElement, or_
from sqlmodel import col

MAX_SEARCH_CHARS = 200
# Each term adds a condition per column (SQLite bounds the depth of an expression)
MAX_TERMS = 20

# A text between double quotes (not closed while it is typed: up to the end), else a word
_WORD = re.compile(r'"[^"]*"?|\S+')


def search_words(search: str | None) -> list[str]:
    """The words of a search (its first 200 characters); a quoted text is one word, which keeps
    its quotes: it is never read as a filter."""
    return _WORD.findall((search or "")[:MAX_SEARCH_CHARS])


def text_terms(words: Iterable[str]) -> list[str]:
    """The distinct texts to find for these words, without their quotes (20 at most)."""
    terms = (" ".join(w.strip('"').split()) if w.startswith('"') else w for w in words)
    return list(dict.fromkeys(term for term in terms if term))[:MAX_TERMS]


def contains_any(columns: Collection[Any], terms: Iterable[str]) -> ColumnElement[bool]:
    """Filter of the rows with at least one of ``terms`` in one of ``columns`` (case-insensitive,
    LIKE wildcards escaped)."""
    conditions = []
    for term in terms:
        escaped = term.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        conditions += [col(column).ilike(f"%{escaped}%", escape="\\") for column in columns]
    return or_(*conditions)
