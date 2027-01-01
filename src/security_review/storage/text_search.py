"""Text typed in the search of a list: its words, and the filters that find them.

``scan base`` finds what contains both words, in any order, ``"scan base"`` only this exact text
and ``scan OR base`` one of the words or both (``a OR b c``: a or b, and c).
"""

import re
from collections.abc import Callable, Collection
from typing import Any

from sqlalchemy import ColumnElement, or_
from sqlmodel import col

MAX_SEARCH_CHARS = 200

# A text between double quotes (not closed while it is typed: up to the end), else a word
_WORD = re.compile(r'"[^"]*"?|\S+')
# In capitals: "or" is a word of the text
_OR = "OR"


def search_words(search: str | None) -> list[str]:
    """The words of a search (its first 200 characters); a quoted text is one word, which keeps
    its quotes: it is never read as a filter."""
    return _WORD.findall((search or "")[:MAX_SEARCH_CHARS])


def _groups(words: list[str]) -> list[list[str]]:
    """The words to find, those linked by ``OR`` together; an ``OR`` that links nothing (still
    being typed) is ignored, except alone: it is then the text to find."""
    if words == [_OR]:
        return [words]
    groups: list[list[str]] = []
    linked = False
    for word in words:
        if word == _OR:
            linked = bool(groups)
        elif linked:
            groups[-1].append(word)
            linked = False
        else:
            groups.append([word])
    return groups


def search_filters(
    words: list[str], to_filter: Callable[[str], ColumnElement[bool] | None]
) -> list[ColumnElement[bool]]:
    """The filters of a search, which all apply: one for each word, or for the words linked by
    ``OR``. ``to_filter`` gives the filter of a word, None to ignore it."""
    filters = []
    for group in _groups(words):
        found = [f for word in group if (f := to_filter(word)) is not None]
        if found:
            filters.append(or_(*found))
    return filters


def contains(columns: Collection[Any], word: str) -> ColumnElement[bool] | None:
    """Filter of the rows with this word, or this quoted text, in one of ``columns``
    (case-insensitive, LIKE wildcards escaped); None for an empty text."""
    text = " ".join(word.strip('"').split()) if word.startswith('"') else word
    if not text:
        return None
    escaped = text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    return or_(*(col(column).ilike(f"%{escaped}%", escape="\\") for column in columns))
