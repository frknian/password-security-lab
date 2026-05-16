"""AI assistant provider interfaces."""

from __future__ import annotations

from abc import ABC, abstractmethod


class AssistantProvider(ABC):
    name = "base"

    @abstractmethod
    def answer(self, question: str, context: dict) -> str:
        raise NotImplementedError
