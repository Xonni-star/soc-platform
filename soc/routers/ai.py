"""Phase 13: kontrollierte KI-API des eigenständigen SOC.

Kein Endpunkt gibt Provider-Secrets zurück. Alle Mutationen und Freigaben
laufen über serverseitiges RBAC und das zentrale ``audit_log``. Werkzeuge
werden nie automatisch ausgeführt.
"""
from __future__ import annotations

import json

from fastapi import APIRouter, Depends, Request, status as http_status
from pydantic import BaseModel, ConfigDict, Field

from .. import ai, db, security
from ..api_helpers import actor, fail, integer

router = APIRouter(prefix="/api/ai", tags=["soc-ai-analyst-copilot"])


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class ProviderModel(StrictModel):
    id: str = Field(min_length=2, max_length=60)
    name: str = Field(min_length=2, max_length=120)
    base_url: str = Field(min_length=8, max_length=500)
    model: str = Field(min_length=1, max_length=120)
    kind: str = Field(default="openai_compatible", max_length=40)
    api_key: str = Field(default="", max_length=500)
    enabled: bool = False


class KnowledgeModel(StrictModel):
    title: str = Field(min_length=2, max_length=200)
    content: str = Field(min_length=1, max_length=20000)
    source_module: str = Field(default="manual", max_length=40)
    source_ref: str = Field(default="", max_length=160)


class SessionModel(StrictModel):
    title: str = Field(default="KI-Analyse", max_length=120)
    context_type: str = Field(default="overview", max_length=40)
    context_ref: str = Field(default="", max_length=160)


class AskModel(StrictModel):
    question: str = Field(min_length=3, max_length=4000)
    provider_id: str = Field(default="", max_length=60)
    context_type: str = Field(default="overview", max_length=40)
    context_ref: str = Field(default="", max_length=160)
    session_id: int = Field(default=0, ge=0)


class ToolProposalModel(StrictModel):
    tool_name: str = Field(min_length=3, max_length=80)
    payload: dict = Field(default_factory=dict)
    session_id: int = Field(default=0, ge=0)


class DecisionModel(StrictModel):
    decision: str = Field(min_length=3, max_length=20)
    reason: str = Field(min_length=3, max_length=1000)


def _audit(con, who, ip, action, entity, entity_id, detail, current=None, severity="info"):
    db.audit(con, who, action, entity, entity_id, detail[:1900],
             actor_id=(current or {}).get("user_id"), ip=ip, severity=severity)


def _brief(value) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, default=str)[:700]


# ---------------------------------------------------------------------------
# Status und Kataloge
# ---------------------------------------------------------------------------

@router.get("/status")
def get_status(current: dict = Depends(security.require("ai.view"))):
    with db.session() as con:
        return ai.status(con)


@router.get("/tools")
def get_tools(current: dict = Depends(security.require("ai.view"))):
    return {"items": ai.list_tools(),
            "classes": list(ai.ACCESS_CLASSES),
            "statement": "Schreib- und Ausführungsaufrufe benötigen eine menschliche Freigabe."}


@router.get("/provider-health")
def get_provider_health(limit: int = 100, current: dict = Depends(security.require("ai.view"))):
    with db.session() as con:
        return {"items": ai.provider_health(con, integer(limit, 100, 1, 500))}


@router.get("/injection-events")
def get_injection_events(limit: int = 100, current: dict = Depends(security.require("ai.view"))):
    with db.session() as con:
        return {"items": ai.injection_events(con, integer(limit, 100, 1, 500))}


# ---------------------------------------------------------------------------
# Provider: nie Secrets im Response, Status erst nach echtem Test
# ---------------------------------------------------------------------------

@router.get("/providers")
def get_providers(current: dict = Depends(security.require("ai.view"))):
    with db.session() as con:
        return {"items": ai.list_providers(con),
                "note": "Secrets werden ausschließlich verschlüsselt gespeichert und nie angezeigt."}


@router.post("/providers", status_code=http_status.HTTP_201_CREATED)
def create_provider(body: ProviderModel, request: Request,
                    current: dict = Depends(security.require("ai.manage"))):
    who, ip = actor(current, request)
    try:
        with db.session(write=True) as con:
            result = ai.upsert_provider(con, provider_id=body.id, name=body.name,
                                        base_url=body.base_url, model=body.model, kind=body.kind,
                                        api_key=body.api_key, enabled=body.enabled, actor=who)
            _audit(con, who, ip, "ai_provider_configured", "ai_providers", body.id,
                   "old={} new={} reason=Provider angelegt; Secrets verschlüsselt".format(
                       _brief({}), _brief(result)), current, "warning")
    except ValueError as exc:
        fail(http_status.HTTP_400_BAD_REQUEST, str(exc))
    return result


@router.put("/providers/{provider_id}")
def update_provider(provider_id: str, body: ProviderModel, request: Request,
                    current: dict = Depends(security.require("ai.manage"))):
    who, ip = actor(current, request)
    try:
        with db.session(write=True) as con:
            before = ai.get_provider(con, provider_id)
            if before is None:
                fail(http_status.HTTP_404_NOT_FOUND, "Provider nicht gefunden")
            result = ai.upsert_provider(con, provider_id=provider_id, name=body.name,
                                        base_url=body.base_url, model=body.model, kind=body.kind,
                                        api_key=body.api_key, enabled=body.enabled, actor=who)
            _audit(con, who, ip, "ai_provider_configured", "ai_providers", provider_id,
                   "old={} new={} reason=Konfiguration aktualisiert".format(
                       _brief(before), _brief(result)), current, "warning")
    except ValueError as exc:
        fail(http_status.HTTP_400_BAD_REQUEST, str(exc))
    return result


@router.post("/providers/{provider_id}/test")
def test_provider(provider_id: str, request: Request,
                  current: dict = Depends(security.require("ai.manage"))):
    who, ip = actor(current, request)
    with db.session(write=True) as con:
        if not ai.get_provider(con, provider_id):
            fail(http_status.HTTP_404_NOT_FOUND, "Provider nicht gefunden")
        result = ai.test_provider(con, provider_id, who)
        _audit(con, who, ip, "ai_provider_tested", "ai_providers", provider_id,
               "status={} reason=Echter Verbindungscheck".format(result["status"]),
               current, "info" if result["ok"] else "warning")
    return result


@router.delete("/providers/{provider_id}")
def delete_provider(provider_id: str, request: Request,
                    current: dict = Depends(security.require("ai.manage"))):
    who, ip = actor(current, request)
    with db.session(write=True) as con:
        before = ai.get_provider(con, provider_id)
        if before is None:
            fail(http_status.HTTP_404_NOT_FOUND, "Provider nicht gefunden")
        result = ai.disable_provider(con, provider_id, who)
        _audit(con, who, ip, "ai_provider_disabled", "ai_providers", provider_id,
               "old={} new={} reason=Provider deaktiviert und Secret entfernt".format(
                   _brief(before), _brief(result)), current, "warning")
    return result


# ---------------------------------------------------------------------------
# Wissensbasis
# ---------------------------------------------------------------------------

@router.get("/knowledge")
def get_knowledge(limit: int = 100, current: dict = Depends(security.require("ai.view"))):
    with db.session() as con:
        return {"items": ai.list_knowledge(con, integer(limit, 100, 1, 500)),
                "statement": "Lokale Wissensbasis mit deterministischer Token-Suche, keine semantischen Embeddings."}


@router.post("/knowledge", status_code=http_status.HTTP_201_CREATED)
def add_knowledge(body: KnowledgeModel, request: Request,
                  current: dict = Depends(security.require("ai.manage"))):
    who, ip = actor(current, request)
    try:
        with db.session(write=True) as con:
            result = ai.add_knowledge(con, title=body.title, content=body.content,
                                      source_module=body.source_module, source_ref=body.source_ref,
                                      actor=who)
            status_text = "quarantine" if result["quarantined"] else "active"
            _audit(con, who, ip, "ai_knowledge_added", "ai_knowledge", result["doc_uid"],
                   "new={} status={} reason=Wissensdokument aufgenommen".format(
                       _brief(result), status_text), current,
                   "warning" if result["quarantined"] else "info")
    except ValueError as exc:
        fail(http_status.HTTP_400_BAD_REQUEST, str(exc))
    if result["quarantined"]:
        result["warning"] = ("Dokument enthält erkannte Prompt-Injection-Muster und wurde "
                             "unter Quarantäne gestellt; es wird nicht in Prompts verwendet.")
    return result


@router.post("/knowledge/search")
def search_knowledge(body: dict, current: dict = Depends(security.require("ai.view"))):
    query = str((body or {}).get("query", ""))
    limit = integer((body or {}).get("limit", 5), 5, 1, 20)
    with db.session() as con:
        return {"items": ai.search_knowledge(con, query, limit)}


@router.post("/knowledge/{doc_id}/disable")
def disable_knowledge(doc_id: int, request: Request,
                      current: dict = Depends(security.require("ai.manage"))):
    who, ip = actor(current, request)
    with db.session(write=True) as con:
        if not ai.disable_knowledge(con, doc_id, who):
            fail(http_status.HTTP_404_NOT_FOUND, "Dokument nicht gefunden")
        _audit(con, who, ip, "ai_knowledge_disabled", "ai_knowledge", doc_id,
               "old=active new=inactive reason=Dokument manuell deaktiviert", current, "warning")
    return {"ok": True}


# ---------------------------------------------------------------------------
# Sitzungen und Analyse
# ---------------------------------------------------------------------------

@router.post("/sessions", status_code=http_status.HTTP_201_CREATED)
def create_session(body: SessionModel, current: dict = Depends(security.require("ai.chat"))):
    with db.session(write=True) as con:
        if body.context_type not in ai.CONTEXT_TYPES:
            fail(http_status.HTTP_400_BAD_REQUEST, "Unbekannter Kontexttyp")
        row = ai.ensure_session(con, current, title=body.title,
                                context_type=body.context_type, context_ref=body.context_ref)
    return {"id": row["id"], "session_uid": row["session_uid"], "status": row["status"]}


@router.get("/sessions")
def get_sessions(limit: int = 100, current: dict = Depends(security.require("ai.view"))):
    with db.session() as con:
        return {"items": ai.list_sessions(con, current, integer(limit, 100, 1, 500))}


@router.get("/sessions/{session_id}")
def get_session(session_id: int, current: dict = Depends(security.require("ai.view"))):
    try:
        with db.session() as con:
            detail = ai.session_detail(con, session_id, current)
    except PermissionError as exc:
        fail(http_status.HTTP_403_FORBIDDEN, str(exc))
    if not detail:
        fail(http_status.HTTP_404_NOT_FOUND, "KI-Sitzung nicht gefunden")
    return detail


@router.post("/ask")
def ask(body: AskModel, request: Request, current: dict = Depends(security.require("ai.chat"))):
    who, ip = actor(current, request)
    try:
        with db.session(write=True) as con:
            result = ai.ask(con, question=body.question, current=current,
                            provider_id=body.provider_id, context_type=body.context_type,
                            context_ref=body.context_ref, session_id=body.session_id)
            _audit(con, who, ip, "ai_analysis_requested", "ai_sessions", result["session_id"],
                   "status={} provider={} prompt_hash={} reason=KI-Analyse angefordert".format(
                       result["status"], body.provider_id or "auto",
                       result.get("prompt_hash") or ai._sha(body.question)),
                   current, "info" if result["status"] == "ok" else "warning")
    except (ValueError, LookupError, PermissionError) as exc:
        fail(http_status.HTTP_400_BAD_REQUEST, str(exc))
    return result


# ---------------------------------------------------------------------------
# Werkzeuge mit Human-in-the-Loop
# ---------------------------------------------------------------------------

@router.post("/tools/proposals", status_code=http_status.HTTP_201_CREATED)
def propose_tool(body: ToolProposalModel, request: Request,
                 current: dict = Depends(security.require("ai.view"))):
    spec = ai.TOOLS.get(body.tool_name)
    if not spec:
        fail(http_status.HTTP_404_NOT_FOUND, "Werkzeug nicht registriert")
    if not security.has_permission(current, spec["permission"]):
        fail(http_status.HTTP_403_FORBIDDEN, "Berechtigung '" + spec["permission"] + "' fehlt")
    who, ip = actor(current, request)
    try:
        with db.session(write=True) as con:
            if body.session_id:
                ai.ensure_session(con, current, session_id=body.session_id)
            else:
                session = ai.ensure_session(con, current, title="Werkzeugfreigabe")
                body.session_id = session["id"]
            result = ai.propose_tool(con, body.session_id, body.tool_name, body.payload,
                                     who, current.get("user_id"))
            _audit(con, who, ip, "ai_tool_proposed", "ai_tool_calls", result["call_uid"],
                   "tool={} class={} hash={} reason=Freigabe angefordert".format(
                       result["tool_name"], result["access_class"], result["payload_hash"]),
                   current, "warning" if result["access_class"] != ai.ACCESS_READ else "info")
    except (ValueError, LookupError, PermissionError) as exc:
        fail(http_status.HTTP_400_BAD_REQUEST, str(exc))
    return result


@router.get("/approvals")
def get_approvals(limit: int = 100, current: dict = Depends(security.require("ai.view"))):
    with db.session() as con:
        return {"items": ai.list_approvals(con, integer(limit, 100, 1, 500))}


@router.get("/tool-calls")
def get_tool_calls(session_id: int = 0, limit: int = 100,
                   current: dict = Depends(security.require("ai.view"))):
    with db.session() as con:
        return {"items": ai.list_tool_calls(con, session_id, integer(limit, 100, 1, 500))}


@router.post("/approvals/{approval_uid}/decide")
def decide(approval_uid: str, body: DecisionModel, request: Request,
           current: dict = Depends(security.require("ai.approve"))):
    who, ip = actor(current, request)
    try:
        with db.session(write=True) as con:
            before = db.one(con, "SELECT * FROM ai_approvals WHERE approval_uid=?", (approval_uid,))
            if not before:
                fail(http_status.HTTP_404_NOT_FOUND, "Freigabe nicht gefunden")
            result = ai.decide_approval(con, approval_uid, body.decision, body.reason, current)
            action = ("ai_tool_approved" if result["status"] in ("executed", "approved")
                      else "ai_tool_rejected" if result["status"] == "rejected"
                      else "ai_tool_failed")
            _audit(con, who, ip, action, "ai_approvals", approval_uid,
                   "old={} new={} reason={}".format(before["status"], result["status"],
                                                    body.reason), current, "warning")
            if result["status"] == "executed":
                _audit(con, who, ip, "ai_tool_executed", "ai_tool_calls", approval_uid,
                       "tool={} result_hash={} reason={}".format(
                           before["tool_name"], result["result_hash"], body.reason),
                       current, "warning")
    except PermissionError as exc:
        fail(http_status.HTTP_403_FORBIDDEN, str(exc))
    except LookupError as exc:
        fail(http_status.HTTP_404_NOT_FOUND, str(exc))
    except ValueError as exc:
        fail(http_status.HTTP_400_BAD_REQUEST, str(exc))
    return result
