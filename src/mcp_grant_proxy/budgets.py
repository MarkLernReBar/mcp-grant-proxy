"""Context byte budgets for tool results handed to a model.

Two independent caps, because they fail differently:

* **per page text** (:func:`apply_page_text_budget`) — one oversized document
  must not crowd out everything else in a result set. It truncates *page body
  text only*, structurally, so the result stays valid JSON and the URLs,
  titles, and metadata the model needs to cite survive.
* **per turn** (:class:`TurnBudget`) — a turn can issue many tool calls and the
  sum is what reaches the model. This cap is cumulative across the turn, and it
  says so explicitly when it runs out instead of silently returning less.

The rules encoded here are the ones that matter in production:

1. Never byte-slice JSON. A truncated JSON document is not a smaller result,
   it is a parse error, and models react to it by inventing structure.
2. Never truncate a URL. A cut URL is worse than no URL: it looks citable.
3. Always mark what was removed, and say how much.
4. Exhaustion is a distinct state from truncation. "Nothing left" gets a typed
   notice, not an empty string, because an empty tool result reads as success.
"""

from __future__ import annotations

import json
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Any

__all__ = [
    "PAGE_TEXT_KEYS",
    "PAGE_TEXT_OMISSION_MARKER",
    "TURN_OMISSION_MARKER",
    "TURN_EXHAUSTED_NOTICE",
    "truncate_page_text",
    "apply_page_text_budget",
    "TurnBudget",
    "Rendered",
    "utf8_len",
]

PAGE_TEXT_KEYS: tuple[str, ...] = ("markdown", "content", "text", "html", "rawHtml")
"""Field names treated as page body text. Deliberately a name allow-list: a
value-blind rule ("truncate any long string") would eat URLs, ids, and error
messages that happen to be long."""

PAGE_TEXT_OMISSION_MARKER = "[content omitted for model budget, {omitted} chars]"
TURN_OMISSION_MARKER = "[turn tool-result budget reached]"
TURN_EXHAUSTED_NOTICE = "tool_result_omitted_turn_budget_exhausted"

_EXHAUSTED_PAYLOAD = json.dumps({"notice": TURN_EXHAUSTED_NOTICE}, separators=(",", ":"))


def utf8_len(text: str) -> int:
    """Byte length of a string as the model's wire format sees it.

    Counting characters instead is the classic budget bug: 4,000 emoji are
    4,000 characters and 16,000 bytes.
    """
    return len(text.encode("utf-8"))


def truncate_page_text(value: str, budget_chars: int) -> str:
    """Cut one page text field to ``budget_chars`` characters plus a marker."""
    if len(value) <= budget_chars:
        return value
    omitted = len(value) - budget_chars
    marker = PAGE_TEXT_OMISSION_MARKER.format(omitted=omitted)
    return f"{value[:budget_chars]}…{marker}"


def apply_page_text_budget(
    value: Any,
    budget_chars: int,
    *,
    text_keys: Iterable[str] = PAGE_TEXT_KEYS,
) -> Any:
    """Deep-walk a tool result and cap each page text field.

    Returns the *same object* when nothing changed, so callers can cheaply
    detect "this result was over budget" with an identity comparison and tests
    can assert that untouched results are untouched.

    URLs and metadata are preserved by construction: only strings whose key is
    in ``text_keys`` are ever treated as page text. Nested lists and dicts are
    walked, so a result envelope of any reasonable shape is handled.

    ``budget_chars < 1`` disables the budget (the documented opt-out).
    """
    if budget_chars < 1:
        return value
    keys = frozenset(text_keys)
    return _walk(value, budget_chars, keys)


def _walk(value: Any, budget_chars: int, text_keys: frozenset[str]) -> Any:
    if isinstance(value, Mapping):
        changed = False
        projected: dict[Any, Any] = {}
        for key, item in value.items():
            if (
                isinstance(key, str)
                and key in text_keys
                and isinstance(item, str)
                and len(item) > budget_chars
            ):
                projected[key] = truncate_page_text(item, budget_chars)
                changed = True
                continue
            nested = _walk(item, budget_chars, text_keys)
            changed = changed or nested is not item
            projected[key] = nested
        return projected if changed else value
    if isinstance(value, list):
        changed = False
        items: list[Any] = []
        for item in value:
            nested = _walk(item, budget_chars, text_keys)
            changed = changed or nested is not item
            items.append(nested)
        return items if changed else value
    if isinstance(value, tuple):
        changed = False
        items = []
        for item in value:
            nested = _walk(item, budget_chars, text_keys)
            changed = changed or nested is not item
            items.append(nested)
        return tuple(items) if changed else value
    return value


@dataclass(frozen=True)
class Rendered:
    """One tool result after the turn budget was applied."""

    text: str
    bytes_used: int
    truncated: bool = False
    exhausted: bool = False


class TurnBudget:
    """Cumulative UTF-8 byte budget for the tool results of a single turn.

    The budget is spent, not reset, by each result: this is the cap that
    actually bounds what one model turn reads. When it is gone, later results
    become an explicit notice rather than an empty string, and the count of
    omitted results is available so the harness can report it.
    """

    def __init__(self, budget_bytes: int) -> None:
        self._limit = max(0, int(budget_bytes))
        self._used = 0
        self._omitted = 0
        self._truncated = 0

    @property
    def limit_bytes(self) -> int:
        return self._limit

    @property
    def used_bytes(self) -> int:
        return self._used

    @property
    def remaining_bytes(self) -> int:
        return max(0, self._limit - self._used)

    @property
    def omitted_results(self) -> int:
        """Results dropped or reduced because the budget ran out."""
        return self._omitted

    @property
    def truncated_results(self) -> int:
        return self._truncated

    def reset(self) -> None:
        """Start a new turn. Budgets are per-turn by construction."""
        self._used = 0
        self._omitted = 0
        self._truncated = 0

    def render(self, payload: Any) -> Rendered:
        """Fit one tool result into the remaining budget.

        ``payload`` may be a string (sent as-is) or any JSON-serialisable
        object, which is serialized compactly. A non-serialisable object is
        stringified rather than raising: dropping a result because it could not
        be encoded is a worse failure than shipping its repr.
        """
        text = payload if isinstance(payload, str) else _dumps(payload)
        size = utf8_len(text)

        if self._limit < 1:
            self._used += size
            return Rendered(text=text, bytes_used=size)

        remaining = self.remaining_bytes
        if remaining <= 0:
            self._omitted += 1
            return Rendered(
                text=_EXHAUSTED_PAYLOAD, bytes_used=0, truncated=True, exhausted=True
            )

        if size <= remaining:
            self._used += size
            return Rendered(text=text, bytes_used=size)

        # Cut on a UTF-8 boundary: decode with errors="ignore" so a multi-byte
        # character split by the cut is dropped rather than producing a
        # replacement character the model would read as content.
        marker = f"…{TURN_OMISSION_MARKER}"
        marker_bytes = utf8_len(marker)
        if remaining <= marker_bytes:
            # There is no room to say "and then more"; saying nothing is worse
            # than saying so explicitly.
            self._used = self._limit
            self._omitted += 1
            return Rendered(
                text=_EXHAUSTED_PAYLOAD, bytes_used=0, truncated=True, exhausted=True
            )
        head_budget = remaining - marker_bytes
        head = text.encode("utf-8")[:head_budget].decode("utf-8", errors="ignore")
        candidate = head + marker
        self._used += utf8_len(candidate)
        self._truncated += 1
        self._omitted += 1
        return Rendered(text=candidate, bytes_used=utf8_len(candidate), truncated=True)


def _dumps(payload: Any) -> str:
    try:
        return json.dumps(payload, separators=(",", ":"), ensure_ascii=False)
    except (TypeError, ValueError):
        return str(payload)
