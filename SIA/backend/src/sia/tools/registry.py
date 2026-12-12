"""Centralized Tool Registry for SIA.

Purpose:
    Acts as the single catalog of approved tools.
    - The Planner reads tool schemas from here to know what tools exist.
    - The Executor looks up tools here so unregistered tools can never run.
"""

from __future__ import annotations

from typing import Any

from sia.tools.base import BaseTool


class ToolRegistry:
    """In-memory catalog of registered SIA tools."""

    def __init__(self) -> None:
        self._tools: dict[str, BaseTool] = {}

    def register(self, tool: BaseTool) -> None:
        """Register a tool by its unique name."""
        if tool.name in self._tools:
            raise ValueError(f"Tool '{tool.name}' is already registered.")
        self._tools[tool.name] = tool

    def get(self, name: str) -> BaseTool:
        """Retrieve a registered tool by name or raise KeyError."""
        if name not in self._tools:
            raise KeyError(f"Tool '{name}' is not registered.")
        return self._tools[name]

    def list_tools(self) -> list[dict[str, Any]]:
        """Return tool metadata and JSON schemas for the Planner/LLM."""
        catalog: list[dict[str, Any]] = []
        for tool in self._tools.values():
            catalog.append(
                {
                    "name": tool.name,
                    "description": tool.description,
                    "impact_level": tool.impact_level.value,
                    "input_schema": tool.input_schema.model_json_schema(),
                }
            )
        return catalog
