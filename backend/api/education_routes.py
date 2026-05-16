"""Education glossary routes."""

from __future__ import annotations

from fastapi import APIRouter, HTTPException

from backend.services.education_glossary import get_contextual_explanation, get_term, list_terms, search_terms


router = APIRouter(prefix="/api/education", tags=["education"])


@router.get("/glossary")
def glossary(q: str = "", category: str | None = None, difficulty: str | None = None) -> list[dict]:
    if q or category or difficulty:
        return search_terms(q, category, difficulty)
    return list_terms()


@router.get("/glossary/{term_id}")
def glossary_term(term_id: str) -> dict:
    term = get_term(term_id)
    if not term:
        raise HTTPException(status_code=404, detail="Glossary term not found.")
    return term


@router.post("/glossary/{term_id}/context")
def glossary_context(term_id: str, report_context: dict) -> dict:
    term = get_term(term_id)
    if not term:
        raise HTTPException(status_code=404, detail="Glossary term not found.")
    return {"term_id": term_id, "contextual_explanation": get_contextual_explanation(term_id, report_context)}
