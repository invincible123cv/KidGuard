"""API error type (framework-free)."""
from __future__ import annotations


class ApiError(Exception):
    """Raised anywhere; main.py turns it into {"error": code, "detail": text}."""

    def __init__(self, status: int, code: str, detail: str = "", headers: dict | None = None):
        super().__init__(f"{status} {code}: {detail}")
        self.status = status
        self.code = code
        self.detail = detail or code.replace("_", " ")
        self.headers = headers or {}


def not_found(what: str = "resource") -> ApiError:
    # Ownership failures also use 404 so existence is never leaked.
    return ApiError(404, "not_found", f"{what} not found")


def forbidden(detail: str = "not allowed") -> ApiError:
    return ApiError(403, "forbidden", detail)
