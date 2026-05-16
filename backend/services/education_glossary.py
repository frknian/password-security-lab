"""Education glossary service."""

from __future__ import annotations

from core.education_glossary import (
    get_contextual_explanation,
    get_term_by_id,
    list_terms,
    search_terms,
)


def get_term(term_id: str) -> dict | None:
    return get_term_by_id(term_id)


__all__ = ["list_terms", "search_terms", "get_term", "get_contextual_explanation"]
