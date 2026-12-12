"""Base Tool Interface for SIA.

Purpose:
    Defines the strict contract that EVERY information-gathering tool must follow.
    Tools are completely independent of the LLM: they accept validated Pydantic
    arguments and return raw output without making security conclusions.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any

from pydantic import BaseModel, Field

from sia.models import ImpactLevel, RawFormat


class RawToolOutput(BaseModel):
    """Standardized wrapper for the raw output returned by any tool."""

    raw_format: RawFormat
    raw_content: str
    exit_code: int = 0
    duration_ms: int = Field(default=0, ge=0)
    error: str | None = None


class BaseTool(ABC):
    """Abstract base class for all SIA information-gathering tools."""

    name: str
    description: str
    impact_level: ImpactLevel = ImpactLevel.PASSIVE
    input_schema: type[BaseModel]

    def validate_input(self, arguments: dict[str, Any]) -> BaseModel:
        """Validate raw argument dictionary against the tool's Pydantic input schema."""
        return self.input_schema.model_validate(arguments)

    @abstractmethod
    def execute(self, params: BaseModel) -> RawToolOutput:
        """Run the tool using already-validated parameters and return raw output."""
