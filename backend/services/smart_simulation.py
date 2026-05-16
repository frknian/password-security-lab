"""Backend adapter for smart simulation recommendations."""

from __future__ import annotations

from core.smart_simulation import recommend_simulation_settings


def recommend_settings(
    analysis: dict,
    algorithm: str,
    profile: str = "Auto Recommended",
    user_wordlist_available: bool = False,
    smart_profile_inputs: bool = False,
) -> dict:
    return recommend_simulation_settings(
        analysis,
        algorithm,
        user_wordlist_available=user_wordlist_available,
        smart_profile_inputs=smart_profile_inputs,
        requested_profile=profile,
    )
