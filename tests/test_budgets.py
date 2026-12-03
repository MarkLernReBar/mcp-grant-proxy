"""Context byte budgets: structural truncation, not JSON slicing."""

from __future__ import annotations

import json

from mcp_grant_proxy.budgets import (
    PAGE_TEXT_KEYS,
    TURN_EXHAUSTED_NOTICE,
    TURN_OMISSION_MARKER,
    TurnBudget,
    apply_page_text_budget,
    truncate_page_text,
    utf8_len,
)

# -- per page text ---------------------------------------------------------


def test_truncate_page_text_reports_how_much_was_dropped() -> None:
    text = "a" * 100
    out = truncate_page_text(text, 40)
    assert out.startswith("a" * 40)
    assert "omitted for model budget, 60 chars" in out


def test_text_within_budget_is_returned_unchanged() -> None:
    assert truncate_page_text("short", 100) == "short"


def test_page_budget_truncates_only_page_text_and_preserves_metadata() -> None:
    payload = {
        "url": "https://example.test/a/very/long/path?with=query&and=more",
        "title": "T" * 300,
        "status": 200,
        "markdown": "m" * 500,
        "links": ["https://example.test/one", "https://example.test/two"],
        "metadata": {"fetched_at": "2026-01-01T00:00:00Z", "bytes": 500},
    }
    projected = apply_page_text_budget(payload, 100)

    # Page body text: truncated.
    assert len(projected["markdown"]) > 100
    assert "omitted for model budget" in projected["markdown"]
    # URL, title, links, metadata: untouched.
    assert projected["url"] == payload["url"]
    assert projected["links"] == payload["links"]
    assert projected["metadata"] == payload["metadata"]
    assert projected["title"] == payload["title"]
    assert projected["status"] == 200


def test_page_budget_keeps_json_valid_and_walks_nesting() -> None:
    payload = {
        "documents": [
            {"markdown": "x" * 400, "url": "https://example.test/1"},
            {"content": "y" * 400, "html": "z" * 400, "url": "https://example.test/2"},
        ]
    }
    projected = apply_page_text_budget(payload, 50)
    encoded = json.dumps(projected)
    reparsed = json.loads(encoded)  # a cut JSON document would fail here
    assert reparsed["documents"][0]["url"] == "https://example.test/1"
    assert "omitted for model budget" in reparsed["documents"][0]["markdown"]
    assert "omitted for model budget" in reparsed["documents"][1]["content"]
    assert "omitted for model budget" in reparsed["documents"][1]["html"]


def test_page_budget_returns_the_same_object_when_nothing_changed() -> None:
    payload = {"url": "https://example.test", "markdown": "short"}
    assert apply_page_text_budget(payload, 100) is payload


def test_page_budget_disabled_by_zero() -> None:
    payload = {"markdown": "x" * 10_000}
    assert apply_page_text_budget(payload, 0) is payload


def test_a_long_string_under_a_non_page_key_is_never_truncated() -> None:
    """A URL or an error message that happens to be long must survive intact."""
    payload = {
        "url": "u" * 900,
        "error": "e" * 900,
        "id": "i" * 900,
        "markdown": "m" * 900,
    }
    projected = apply_page_text_budget(payload, 100)
    assert projected["url"] == payload["url"]
    assert projected["error"] == payload["error"]
    assert projected["id"] == payload["id"]
    assert len(projected["markdown"]) < 200


def test_page_text_keys_are_the_documented_set() -> None:
    assert PAGE_TEXT_KEYS == ("markdown", "content", "text", "html", "rawHtml")


# -- per turn --------------------------------------------------------------


def test_utf8_len_counts_bytes_not_characters() -> None:
    assert utf8_len("abc") == 3
    assert utf8_len("é") == 2
    assert utf8_len("🙂") == 4


def test_turn_budget_passes_results_that_fit() -> None:
    budget = TurnBudget(100)
    first = budget.render("a" * 40)
    second = budget.render({"k": "v"})
    assert first.truncated is False
    assert second.truncated is False
    assert budget.used_bytes == 40 + utf8_len('{"k":"v"}')
    assert budget.remaining_bytes == 100 - budget.used_bytes


def test_turn_budget_is_cumulative_across_results() -> None:
    budget = TurnBudget(60)
    first = budget.render("a" * 20)
    second = budget.render("b" * 200)
    assert first.text == "a" * 20
    assert second.truncated is True
    assert TURN_OMISSION_MARKER in second.text
    assert budget.used_bytes <= 60
    assert budget.omitted_results == 1


def test_turn_budget_exhaustion_is_an_explicit_notice_not_an_empty_string() -> None:
    budget = TurnBudget(20)
    budget.render("a" * 20)
    starved = budget.render("b" * 20)
    assert starved.exhausted is True
    payload = json.loads(starved.text)
    assert payload["notice"] == TURN_EXHAUSTED_NOTICE
    assert budget.omitted_results == 1


def test_turn_budget_that_cannot_fit_the_marker_is_exhausted() -> None:
    budget = TurnBudget(30)
    budget.render("a" * 5)
    rendered = budget.render("b" * 100)
    assert rendered.exhausted is True
    assert json.loads(rendered.text)["notice"] == TURN_EXHAUSTED_NOTICE
    assert budget.used_bytes == 30


def test_turn_budget_never_exceeds_its_limit() -> None:
    budget = TurnBudget(1000)
    for index in range(50):
        rendered = budget.render(json.dumps({"index": index, "pad": "p" * (index * 7)}))
        assert budget.used_bytes <= 1000
        assert utf8_len(rendered.text) <= 1000
    assert budget.omitted_results > 0


def test_turn_budget_truncation_is_utf8_safe() -> None:
    # 4-byte characters: a naive slice would split one and produce U+FFFD.
    budget = TurnBudget(41)
    rendered = budget.render("🙂" * 40)
    assert "\ufffd" not in rendered.text
    rendered.text.encode("utf-8").decode("utf-8")  # must round-trip
    assert utf8_len(rendered.text) <= 41
    assert TURN_OMISSION_MARKER in rendered.text


def test_turn_budget_reset_starts_a_new_turn() -> None:
    budget = TurnBudget(10)
    budget.render("a" * 20)
    assert budget.used_bytes > 0
    budget.reset()
    assert budget.used_bytes == 0
    assert budget.omitted_results == 0
    assert budget.render("ok").truncated is False


def test_turn_budget_of_zero_disables_the_cap() -> None:
    budget = TurnBudget(0)
    rendered = budget.render("a" * 10_000)
    assert rendered.truncated is False
    assert len(rendered.text) == 10_000


def test_turn_budget_accepts_objects_and_stringifies_unserialisable_ones() -> None:
    budget = TurnBudget(1000)
    assert json.loads(budget.render({"a": 1}).text) == {"a": 1}

    class Opaque:
        def __str__(self) -> str:
            return "opaque"

    assert budget.render(Opaque()).text == "opaque"
