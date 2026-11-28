"""Gemeinsame Hilfsfunktionen für API-Router."""
from __future__ import annotations

from fastapi import HTTPException, Request


def client_ip(request: Request) -> str:
    # X-Forwarded-For wird nicht vertraut, sondern immer die direkte Peer-Adresse protokolliert.
    return request.client.host if request.client else ""


def actor(user: dict, request: Request) -> tuple[str, str]:
    return str(user.get("usr", "system")), client_ip(request)


def integer(value, default: int, minimum=0, maximum=100000) -> int:
    try:
        return max(minimum, min(maximum, int(value)))
    except (TypeError, ValueError):
        return default


def json_body(model):
    """Akzeptiert Pydantic-Modelle und rohe Dicts (für kompakte Router)."""
    return model


def fail(status: int, message: str):
    raise HTTPException(status_code=status, detail=message)
