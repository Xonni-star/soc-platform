"""P36 – Laufzeitmessung und SLO-Status aus echten Requests."""
from __future__ import annotations

from fastapi import APIRouter, Depends

from .. import performance_monitoring, security

router = APIRouter(tags=["monitoring"])


@router.get("/api/monitoring/performance")
def performance(user: dict = Depends(security.require("analytics.view"))):
    return performance_monitoring.summary(window_seconds=300)


@router.get("/api/monitoring/slo")
def slo(user: dict = Depends(security.require("system.view"))):
    return performance_monitoring.slo_status()


@router.get("/api/monitoring/snapshot")
def snapshot(user: dict = Depends(security.require("system.view"))):
    return performance_monitoring.snapshot()
