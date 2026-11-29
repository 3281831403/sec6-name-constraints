"""Public contract tests for name constraints evaluation."""

from __future__ import annotations

import pytest

from namecon import check_name, parse_constraints


def test_dns_match_respects_label_boundary() -> None:
    result = check_name(
        {"dns": "badexample.com"},
        {"permitted": [{"type": "dns", "value": ".example.com"}]},
    )
    assert result["permitted"] is False


def test_dns_match_is_case_insensitive() -> None:
    result = check_name(
        {"dns": "A.EXAMPLE.COM"},
        {"permitted": [{"type": "dns", "value": ".example.com"}]},
    )
    assert result["permitted"] is True


def test_excluded_subtree_wins_over_permitted() -> None:
    result = check_name(
        {"dns": "api.example.com"},
        {
            "permitted": [{"type": "dns", "value": ".example.com"}],
            "excluded": [{"type": "dns", "value": ".api.example.com"}],
        },
    )
    assert result["permitted"] is False
    assert result["reason"] == "excluded"


def test_empty_permitted_list_is_unconstrained() -> None:
    result = check_name({"dns": "anything.example"}, {"permitted": []})
    assert result["permitted"] is True


def test_unknown_name_form_is_rejected() -> None:
    with pytest.raises(ValueError):
        parse_constraints(
            {"permitted": [{"type": "uri", "value": "https://example.com"}]}
        )