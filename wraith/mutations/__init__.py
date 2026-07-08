"""Mutation registry.

Each mutation module exports a `build(...)` function returning a list of
TokenVariant objects. Some modules require the parsed JWT (JWT-family
mutations), others operate at the request layer (headers, verb,
session) and take the request template instead.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass
class TokenVariant:
    module: str
    name: str
    description: str
    token: str = ""
    headers: dict[str, str] = field(default_factory=dict)
    cookies: dict[str, str] = field(default_factory=dict)
    method_override: str | None = None
    path_override: str | None = None
    body_override: bytes | None = None
    severity_hint: str = "HIGH"
    remediation: str = ""

    @property
    def id(self) -> str:
        return f"{self.module}::{self.name}"
