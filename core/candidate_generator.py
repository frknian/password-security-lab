"""Backward-compatible import wrapper for the unified candidate generators."""

from __future__ import annotations

from core.candidate_generators import CandidateGenerator, mask_from_analysis, priority_words


__all__ = ["CandidateGenerator", "mask_from_analysis", "priority_words"]
