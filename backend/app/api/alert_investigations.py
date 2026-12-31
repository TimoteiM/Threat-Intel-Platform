"""
Alert body investigation endpoints.

POST   /api/alert-investigations/extract    → Parse an alert body (no collectors)
POST   /api/alert-investigations            → Queue a full alert-body investigation (JSON)
POST   /api/alert-investigations/raw        → Same, with the raw alert text as the body
GET    /api/alert-investigations            → List past runs
GET    /api/alert-investigations/{run_id}   → Run status + aggregated JSON reports
GET    /api/alert-investigations/{run_id}/export → Download that report list
POST   /api/alert-investigations/{run_id}/cancel → Cancel a queued/running run
DELETE /api/alert-investigations/{run_id}   → Delete a run

The completed run payload carries `reports`: the AI assistant's reading of the
whole alert first, then one JSON report per extracted indicator. That list is
the integration contract for external platforms that send us alert bodies — see
app.services.alert_body_investigation_service. `/export` serves exactly that list
as a file so a reporting platform can pull it with one GET.
"""

from __future__ import annotations

import asyncio
import json
import logging
import time
import re
import uuid
from datetime import datetime, timedelta, timezone
from typing import Annotated, Any

from fastapi import APIRouter, Body, HTTPException, Path as FastAPIPath, Query, Request, Response
from starlette.concurrency import run_in_threadpool

from app.services import absence
from app.services import alert_reanalysis
from app.services import tenant_feed
from app.services import tenant_scope
from fastapi.encoders import jsonable_encoder
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field, ValidationError
from sqlalchemy.orm import defer
from sqlalchemy import func, or_, select

import redis as redis_lib

from app.config import get_settings
from app.dependencies import DBSession
from app.models.database import AlertBodyInvestigationRun, Investigation
from app.models.schemas import AlertBodyExtractRequest, AlertBodyInvestigationCreate
from app.services.alert_body_investigation_service import (
    ALERT_REPORT_SCHEMA_VERSION,
    summarize_indicator_reports,
)
from app.services.alert_investigation_spawn_service import (
    hydrate_pending_reports,
    load_outcomes,
    pending_investigation_ids,
)
from app.services.alert_indicator_summary_service import build_indicator_summary
from app.services.alert_ingest_service import (
    CallbackUrlError,
    alert_body_hash,
    find_duplicate_run,
    find_run_by_external_ref,
    validate_callback_url,
)
from app.services.exclusion_service import apply_to_indicators, load_matcher
from app.services.alert_ioc_extraction_service import extract_alert_indicators
from app.services.alert_payload_service import (
    document_in_text,
    looks_like_siem_alert,
    normalize_alert_payload,
)
from app.services import alert_report_render_service
from app.services.alert_report_document_service import build_report_document
from app.services.alert_report_export_service import build_documents, investigation_ids_in
from app.services.alert_correlation_service import case_for_run
from app.services.alert_correlation_graph_service import (
    DEFAULT_WINDOW_HOURS as CORRELATION_GRAPH_DEFAULT_HOURS,
    MAX_WINDOW_HOURS as CORRELATION_GRAPH_MAX_HOURS,
    build_correlation_graph,
)
from app.services.alert_field_service import (
    SEVERITY_ONLY_FIELDS,
    SUPPRESSIBLE_FIELDS,
    client_of,
    entity_of,
    event_time_of,
    extract_alert_fields,
    is_pre_correlated,
    source_of,
    detection_name_of,
)
from app.services.endpoint_event_service import parse_endpoint_events
from app.services.indicator_history_service import (
    annotate_indicators,
    find_prior_investigations,
    pairs_from_indicators,
)
from app.tasks.alert_body_task import run_alert_body_investigation_task
from app.tasks.cancellation import find_task_ids, revoke_task_ids

router = APIRouter(prefix="/api/alert-investigations", tags=["alert-investigations"])
logger = logging.getLogger(__name__)


# What an in-process caller counts as. Reachable only when there is no HTTP
# request at all — FastAPI always injects one, and the auth middleware always
# sets `state.identity` or rejects the call before a handler runs — so this is
# the direct-call path used by the service tests, not a way in from outside.
# `test_every_route_takes_a_request` pins that invariant.
_IN_PROCESS = {"kind": "internal", "all_tenants": True, "tenant_ids": []}


def _identity(request: Request | None) -> dict[str, Any] | None:
    """The authenticated caller, as the auth middleware left it."""
    if request is None:
        return dict(_IN_PROCESS)
    state = getattr(request, "state", None)
    if state is None:
        # A request-shaped object with no state never went through the auth
        # middleware — the in-process path again, not an anonymous caller.
        return dict(_IN_PROCESS)
    return getattr(state, "identity", None)


def _scope(request: Request, tenant: str | None = None) -> "tenant_scope.TenantScope":
    try:
        return tenant_scope.requested_scope(tenant_scope.scope_of(_identity(request)), tenant)
    except tenant_scope.TenantForbidden as exc:
        raise HTTPException(403, str(exc)) from None


def _log_selection(result_json: dict[str, Any] | None) -> dict[str, Any]:
    """The AI's log-selection summary, wherever the pipeline put it.

    One reader, because two of them disagreed: the context view looked under
    `assistant_report` while the pipeline writes `ai_report`, so the "considered
    by the AI" marks never appeared on any event.
    """
    result = result_json or {}
    for key in ("ai_report", "assistant_report"):
        selection = (result.get(key) or {}).get("log_selection")
        if selection:
            return dict(selection)
    return dict(result.get("log_selection") or {})


ACTIVE_STATUSES = {"queued", "processing", "running"}

# Synchronous ingest: how long a caller may hold the connection open. A run with
# spawned domain investigations can take far longer than any sane HTTP timeout,
# so the wait is bounded and falls back to the queued response.
DEFAULT_WAIT_TIMEOUT_SECONDS = 300
MIN_WAIT_TIMEOUT_SECONDS = 5
MAX_WAIT_TIMEOUT_SECONDS = 900
WAIT_POLL_SECONDS = 2
# Extraction is linear at roughly six seconds per megabyte, so a very large body
# is affordable in a background worker but not unbounded — a 100 MB paste would
# hold a worker thread for ten minutes. Everything is stored and accepted; only
# what is scanned for indicators is capped, and the run says when that happened.
MAX_ANALYSED_ALERT_BODY_CHARS = 10_000_000


@router.post("/extract")
async def extract_indicators(
    db: DBSession,
    payload: dict[str, Any] = Body(...),
    max_indicators: int = 30,
) -> dict[str, Any]:
    """
    Parse an alert and return what would be investigated — no collectors, no run.

    Accepts the same two shapes as the ingest route: `{"alert_body": "…"}` or the
    sender's own alert document. The dry run is how you check a new feed's format
    without spending collector or AI budget on it.
    """
    request = _request_from_payload(payload, max_indicators=max_indicators)
    alert_body = _validated_alert_body(request.alert_body)
    analysed_body = alert_body[:MAX_ANALYSED_ALERT_BODY_CHARS]
    body_truncated_for_analysis = len(alert_body) > len(analysed_body)
    extraction = extract_alert_indicators(analysed_body, max_indicators=request.max_indicators)
    excluded = await _apply_exclusions(db, extraction)
    await _attach_prior_investigations(db, extraction["indicators"])
    return {
        "schema_version": ALERT_REPORT_SCHEMA_VERSION,
        "title": request.title,
        "external_ref": request.external_ref,
        "excluded_total": excluded,
        **extraction,
    }


@router.post("")
async def create_alert_investigation(
    db: DBSession,
    payload: dict[str, Any] = Body(...),
    title: str | None = None,
    context: str | None = None,
    external_ref: str | None = None,
    callback_url: str | None = None,
    dedupe: bool | None = None,
    run_ai: bool | None = None,
    spawn_investigations: bool | None = None,
    wait: bool = True,
    wait_timeout: int = DEFAULT_WAIT_TIMEOUT_SECONDS,
    http_request: Request = None,  # type: ignore[assignment]
) -> Any:
    """
    Investigate an alert body and return its report.

    Two request shapes are accepted:

    * **Our schema** — `{"alert_body": "…", "title": …, "callback_url": …}`.
    * **The sender's own alert document** — post the Wazuh/OpenSearch/EDR alert
      as it is. Flattened (`"data.win.system.message": …`) or nested
      (`{"data": {"win": …}}`) both work: the raw event message becomes the alert
      body under a header of the fields that identify the alert, the title comes
      from `title`/`rule.description`, and `_id`/`id` becomes `external_ref`.
      Ingest options travel as query parameters, as they do on `/raw`.

    The request is held until the investigation finishes and returns the report
    list itself — the same array as `/export?format=report` — so a sender gets a
    finished report from one call. `wait=false` returns as soon as the run is
    queued instead (what the UI does, since it navigates to the run page), and
    `wait_timeout` bounds how long the connection is held before falling back to
    that queued response with 202.

    An alert already seen returns the report the first delivery produced, rather
    than investigating it again — so a re-send costs nothing and still answers
    with a report. That it was a duplicate travels on the executive summary as
    `ingest` and in the `X-Alert-Deduplicated` header. With `wait=false` the
    queued-shaped response carries `deduplicated` and a message instead.
    """
    queued = await _create_alert_run(
        _request_from_payload(
            payload,
            title=title,
            context=context,
            external_ref=external_ref,
            callback_url=callback_url,
            dedupe=dedupe,
            run_ai=run_ai,
            spawn_investigations=spawn_investigations,
        ),
        db,
        _identity(http_request),
    )
    if not wait:
        return queued
    return await _wait_for_report(db, queued, timeout=wait_timeout)


def _request_from_payload(payload: dict[str, Any], **options: Any) -> AlertBodyInvestigationCreate:
    """
    Build the run request from either shape of POST body.

    Our own schema is honoured exactly as before — including its validation
    errors. Anything else is treated as the sender's alert document, and query
    parameters fill in what the document cannot say (callback URL, dedupe…),
    never overriding a value the document itself carried.
    """
    supplied = {key: value for key, value in options.items() if value is not None}

    if not looks_like_siem_alert(payload):
        fields = {**supplied, **{k: v for k, v in payload.items() if v is not None}}
        try:
            return AlertBodyInvestigationCreate(**fields)
        except ValidationError as exc:
            raise HTTPException(status_code=422, detail=exc.errors()) from exc

    max_indicators = supplied.pop("max_indicators", None)
    normalized = normalize_alert_payload(payload)
    if not (normalized.get("alert_body") or "").strip():
        raise HTTPException(
            status_code=422,
            detail=(
                "Could not read an alert out of this document: no alert_body field, and no "
                "message/event text among its keys."
            ),
        )
    return AlertBodyInvestigationCreate(
        alert_body=normalized["alert_body"],
        # Taken from the request body only; never from the alert text, which is
        # attacker-influenced content and must not choose its own tenant.
        tenant_id=supplied.get("tenant_id"),
        title=supplied.get("title") or normalized.get("title"),
        external_ref=supplied.get("external_ref") or normalized.get("external_ref"),
        detection_rule_id=supplied.get("detection_rule_id") or normalized.get("detection_rule_id"),
        detection_rule_name=supplied.get("detection_rule_name") or normalized.get("detection_rule_name"),
        context=supplied.get("context"),
        callback_url=supplied.get("callback_url"),
        dedupe=supplied.get("dedupe"),
        run_ai=supplied.get("run_ai", True),
        spawn_investigations=supplied.get("spawn_investigations"),
        **({"max_indicators": max_indicators} if max_indicators else {}),
    )


@router.post("/raw")
async def create_alert_investigation_from_raw_text(
    http_request: Request,
    db: DBSession,
    title: str | None = None,
    context: str | None = None,
    external_ref: str | None = None,
    callback_url: str | None = None,
    dedupe: bool | None = None,
    run_ai: bool = True,
    run_ip_lookup: bool = True,
    spawn_investigations: bool | None = None,
    reuse_prior_investigations: bool | None = None,
    include_raw_evidence: bool = False,
    # Plain default, not Query(...): this handler is called directly in tests and
    # a Query object would reach the model as a non-integer.
    max_indicators: int = 30,
    collectors: str | None = None,
    wait: bool = True,
    wait_timeout: int = DEFAULT_WAIT_TIMEOUT_SECONDS,
) -> Any:
    """
    Same as POST /api/alert-investigations, but the request body *is* the alert.

    Send the alert exactly as your SIEM emitted it with `Content-Type: text/plain`
    — no JSON wrapper, no escaping of the quotes and backslashes a Sysmon line or
    a Windows command line is full of. Everything the JSON form takes as a field
    is a query parameter here.

    The body is decoded as UTF-8 with replacement, because log forwarders send
    whatever encoding the source used and a mangled character is a far better
    outcome than a rejected alert.
    """
    raw = await http_request.body()
    queued = await _create_alert_run(
        AlertBodyInvestigationCreate(
            alert_body=raw.decode("utf-8", errors="replace"),
            title=title,
            context=context,
            external_ref=external_ref,
            callback_url=callback_url,
            dedupe=dedupe,
            run_ai=run_ai,
            run_ip_lookup=run_ip_lookup,
            spawn_investigations=spawn_investigations,
            reuse_prior_investigations=reuse_prior_investigations,
            include_raw_evidence=include_raw_evidence,
            max_indicators=max(1, min(100, int(max_indicators))),
            requested_collectors=(
                [name.strip() for name in collectors.split(",") if name.strip()] if collectors else None
            ),
        ),
        db,
        _identity(http_request),
    )
    if not wait:
        return queued
    return await _wait_for_report(db, queued, timeout=wait_timeout)


@router.patch("/tenants/{tenant_id}")
async def onboard_tenant(
    tenant_id: str,
    db: DBSession,
    body: dict[str, Any] = Body(...),
    http_request: Request = None,  # type: ignore[assignment]
) -> dict[str, Any]:
    """Confirm a client the ingest created, or rename one. Administrators only.

    `_provision_tenant` mints a row the first time an alert names an unknown
    tenant, because refusing that alert would lose it — but it marks the row
    `provisional`, with a name derived mechanically from the id, precisely
    because *a sender naming itself in a URL is not a decision to onboard a
    client*. This is the route that turns that into a decision.

    Until it existed, clearing `provisional` meant a hand-written UPDATE. That
    is the same shape as the owner account that could only be disabled at the
    database: a safeguard with no action to resolve it, which makes the
    safeguard a dead end rather than a step.

    **Activating is a judgement, so it is recorded as one.** Every change
    writes a `tenant_events` row with both sides of it and who made it, in the
    same transaction — a status column says what a tenant is now and can never
    say who decided that.

    Deliberately NOT here: deactivating or deleting a tenant. Alerts are
    already landing against these ids, and removing the row they point at is a
    different and larger decision than confirming one.
    """
    from app.api.auth import has_admin_rights
    from app.models.database import Tenant, TenantEvent

    identity = _identity(http_request)
    if not identity:
        raise HTTPException(401, "Sign in first.")
    if not has_admin_rights(identity.get("role")):
        # 403 rather than 404: the tenant list is already readable by this
        # caller, so refusing to confirm one leaks nothing it cannot see.
        raise HTTPException(403, "Administrator access is required to onboard a client.")

    wanted = _validated_tenant_id(tenant_id)
    if not wanted:
        raise HTTPException(400, "A tenant id is required.")

    row = (
        await db.execute(select(Tenant).where(Tenant.tenant_id == wanted))
    ).scalars().first()
    if row is None:
        raise HTTPException(404, f"No client with id {wanted!r}.")

    before_status, before_name = row.status, row.name

    new_name = body.get("name")
    if new_name is not None:
        new_name = str(new_name).strip()
        if not new_name:
            raise HTTPException(400, "A client name cannot be blank.")
        if len(new_name) > 255:
            raise HTTPException(400, "A client name is at most 255 characters.")
        row.name = new_name

    new_status = body.get("status")
    if new_status is not None:
        new_status = str(new_status).strip().lower()
        if new_status not in ("active", PROVISIONAL):
            raise HTTPException(
                400,
                f"Status must be 'active' or {PROVISIONAL!r}. Deactivating a "
                f"client is not done here — alerts are already arriving for "
                f"this id, and the row they point at is not a toggle.",
            )
        row.status = new_status

    note = body.get("note")
    note = str(note).strip()[:2000] if note is not None else None

    if row.status == before_status and row.name == before_name:
        # Nothing changed, so nothing is recorded. An audit log that fills with
        # no-op rows is one nobody reads.
        return _tenant_json(row, changed=False)

    db.add(
        TenantEvent(
            tenant_id=wanted,
            action="onboarded" if (
                before_status == PROVISIONAL and row.status == "active"
            ) else "updated",
            actor=str(identity.get("username") or identity.get("label") or "")[:128] or None,
            actor_role=str(identity.get("role") or "")[:32] or None,
            from_status=before_status,
            to_status=row.status,
            from_name=before_name,
            to_name=row.name,
            note=note,
        )
    )
    await db.commit()
    await db.refresh(row)
    return _tenant_json(row, changed=True)


def _tenant_json(row: Any, *, changed: bool) -> dict[str, Any]:
    return {
        "tenant_id": row.tenant_id,
        "name": row.name,
        "status": row.status,
        "provisional": row.status == PROVISIONAL,
        "changed": changed,
    }


# Declared here, beside the other `/tenants/...` routes and far above
# `GET /{run_id}`, because that one is a catch-all: registered first it would
# match "tenants" as a run id and this endpoint would 404 or 422 while looking
# present in the source.
@router.get("/tenants")
async def selectable_tenants_for_submission(
    db: DBSession,
    http_request: Request = None,  # type: ignore[assignment]
) -> dict[str, Any]:
    """The clients this caller may file an alert against, and what will run.

    The submission form asks one question — "if I pick this client, what
    happens to the alert?" — and it needs the answer *before* submitting,
    because the honest answer for most clients is "the alert is investigated
    from its body alone".

    Both halves are existing answers, composed rather than recomputed:

    * which tenants are selectable — `_selectable_tenants`, the same scoped
      list the runs page builds its filter from, so a client-restricted
      caller cannot discover a client here that the filter hides.
    * what each has — `integration_status_service.matrix`, the catalogue
      derived from the connectors themselves. A second answer to "is the log
      store usable for this client" is exactly what made the status page
      promise OpenSearch to all 6 tenants when 1 could be queried.

    `siem_query` is called out on its own because it is the one tool whose
    absence changes what the investigation *is*: without it there is no estate
    context and no query agent, only the alert body and the global enrichment
    that every client shares.
    """
    from app.services import integration_status_service as integrations

    scope = _scope(http_request)
    # `_selectable_tenants` answers a *filter's* question, and the filter has
    # one option that is not a client: `__unassigned__`, the runs that name
    # nobody. Offering it here would let an analyst file an alert against it,
    # and `_provision_tenant` would then mint a customer row literally called
    # `__unassigned__` on first use. It is dropped rather than renamed,
    # because "no client" is already this list's empty selection.
    options = [
        option for option in await _selectable_tenants(db, http_request)
        if option.get("tenant_id") != tenant_scope.UNASSIGNED
    ]
    try:
        grid = await integrations.matrix(db, scope=scope)
    except Exception as exc:  # noqa: BLE001
        # The tool grid is the advisory half. A caller must still be able to
        # pick a client when it cannot be built, and must be told that the
        # tools column is missing rather than shown an empty one — an empty
        # column reads as "no tools", which is a different claim.
        logger.warning("Tool availability for the submission form failed: %s", exc)
        return {
            "tenants": options,
            "tools_available": False,
            "tools_unavailable_reason": (
                "The per-client tool list could not be built, so what each "
                "client has is unknown here. Submission is unaffected."
            ),
        }

    cells = grid.get("cells") or {}
    for option in options:
        cell = cells.get(option["tenant_id"]) or {}
        siem = cell.get("opensearch") or {}
        option["siem_query"] = bool(siem.get("configured"))
        option["siem_state"] = siem.get("overall")
        # Only the tools this client actually has, named. Not a count: a count
        # tells nobody which client loses the estate context.
        option["tools"] = sorted(
            tool for tool, entry in cell.items() if entry.get("configured")
        )
    return {"tenants": options, "tools_available": True}


@router.get("/tenants/{tenant_id}/events")
async def tenant_events(
    tenant_id: str,
    db: DBSession,
    http_request: Request = None,  # type: ignore[assignment]
) -> dict[str, Any]:
    """What has happened to this client, newest first.

    Scoped like every other read: a caller who may not read this tenant's
    alerts may not read its history either, and gets a 404 rather than a 403
    so the endpoint does not confirm which clients exist.
    """
    from app.models.database import TenantEvent

    wanted = _validated_tenant_id(tenant_id)
    tenant_scope.assert_can_read(_scope(http_request), wanted)

    rows = (
        await db.execute(
            select(TenantEvent)
            .where(TenantEvent.tenant_id == wanted)
            .order_by(TenantEvent.at.desc(), TenantEvent.id.desc())
            .limit(100)
        )
    ).scalars().all()
    return {
        "tenant_id": wanted,
        "events": [
            {
                "action": e.action,
                "actor": e.actor,
                "actor_role": e.actor_role,
                "from_status": e.from_status,
                "to_status": e.to_status,
                "from_name": e.from_name,
                "to_name": e.to_name,
                "note": e.note,
                "at": e.at.isoformat() if e.at else None,
            }
            for e in rows
        ],
        # An empty list is not "nothing happened": this table began on
        # 2026-10-19 and nothing before it was backfilled, because inventing
        # an actor is worse than having none.
        "recorded_since": "2026-10-19",
    }


@router.post("/tenants/{tenant_id}")
async def create_alert_investigation_for_tenant(
    tenant_id: str,
    db: DBSession,
    payload: dict[str, Any] = Body(...),
    title: str | None = None,
    context: str | None = None,
    external_ref: str | None = None,
    callback_url: str | None = None,
    dedupe: bool | None = None,
    run_ai: bool | None = None,
    spawn_investigations: bool | None = None,
    wait: bool = True,
    wait_timeout: int = DEFAULT_WAIT_TIMEOUT_SECONDS,
    http_request: Request = None,  # type: ignore[assignment]
) -> Any:
    """
    Same as `POST /api/alert-investigations`, with the tenant in the URL.

    This exists because of who sends alerts. NiFi cannot attach an
    `Authorization` header — which is why it is admitted by source address at
    all — but it can template a path per flow. So the path is the only channel
    through which it can state which client an alert belongs to.

    The tenant here **overrides** any `tenant_id` in the body. One request must
    not carry two answers, and the URL is the one the operator configured.

    A tenant that is not configured and active is refused with 400 rather than
    filed somewhere: a typo in a flow's URL is the likeliest mistake here, and
    it needs to surface at the sender.
    """
    request = _request_from_payload(
        payload,
        title=title, context=context, external_ref=external_ref,
        callback_url=callback_url, dedupe=dedupe, run_ai=run_ai,
        spawn_investigations=spawn_investigations,
    )
    # The path wins over anything the body said. One request must not carry two
    # answers, and the URL is the one an operator configured per flow.
    request.tenant_id = tenant_id
    queued = await _create_alert_run(
        request, db, _identity(http_request), declared_via="path"
    )
    if not wait:
        return queued
    return await _wait_for_report(db, queued, timeout=wait_timeout)


@router.post("/tenants/{tenant_id}/raw")
async def create_alert_investigation_from_raw_text_for_tenant(
    tenant_id: str,
    http_request: Request,
    db: DBSession,
    title: str | None = None,
    context: str | None = None,
    external_ref: str | None = None,
    callback_url: str | None = None,
    dedupe: bool | None = None,
    run_ai: bool = True,
    run_ip_lookup: bool = True,
    spawn_investigations: bool | None = None,
    reuse_prior_investigations: bool | None = None,
    include_raw_evidence: bool = False,
    max_indicators: int = 30,
    collectors: str | None = None,
    wait: bool = True,
    wait_timeout: int = DEFAULT_WAIT_TIMEOUT_SECONDS,
) -> Any:
    """
    Same as `POST /api/alert-investigations/raw`, with the tenant in the URL.

    The shape NiFi will actually use: the alert posted as `text/plain` exactly
    as the SIEM emitted it, and the client named by the path.
    """
    raw = await http_request.body()
    queued = await _create_alert_run(
        AlertBodyInvestigationCreate(
            alert_body=raw.decode("utf-8", errors="replace"),
            tenant_id=tenant_id,
            title=title,
            context=context,
            external_ref=external_ref,
            callback_url=callback_url,
            dedupe=dedupe,
            run_ai=run_ai,
            run_ip_lookup=run_ip_lookup,
            spawn_investigations=spawn_investigations,
            reuse_prior_investigations=reuse_prior_investigations,
            include_raw_evidence=include_raw_evidence,
            max_indicators=max(1, min(100, int(max_indicators))),
            requested_collectors=(
                [name.strip() for name in collectors.split(",") if name.strip()] if collectors else None
            ),
        ),
        db,
        _identity(http_request),
        declared_via="path",
    )
    if not wait:
        return queued
    return await _wait_for_report(db, queued, timeout=wait_timeout)


# What a tenant id may look like. Deliberately narrow: this value arrives in a
# URL from an uncredentialed sender and now creates a row, so it must not be
# able to carry a path, a space, or anything that reads as another identifier.
_TENANT_ID_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")

# A tenant that sent alerts before anyone configured it. Selectable and
# accepting alerts — the point is that a new client is never dropped — but
# distinguishable from one a person actually onboarded, so a typo in a NiFi URL
# is a visible row to delete rather than a silent second home for real alerts.
PROVISIONAL = "provisional"


async def _active_tenant_ids(db: DBSession) -> tuple[str, ...]:
    """Every tenant currently accepting alerts.

    Includes provisional ones: they exist precisely because alerts are already
    arriving for them, and excluding them would refuse the second alert from a
    client whose first one was accepted.

    Used for two decisions at ingest: whether a named tenant exists, and
    whether the legacy marker rule still identifies anybody. Both want the same
    list, and reading it twice invites the two answers to disagree.
    """
    from app.models.database import Tenant

    rows = (
        await db.execute(
            select(Tenant.tenant_id).where(Tenant.status.in_(("active", PROVISIONAL)))
        )
    ).scalars().all()
    return tuple(str(t) for t in rows if str(t or "").strip())


def _validated_tenant_id(declared: Any) -> str:
    """The tenant id as it will be stored, or a 400 naming the problem."""
    value = str(declared or "").strip().lower()
    if not value:
        return ""
    if not _TENANT_ID_RE.match(value):
        raise HTTPException(
            400,
            f"Tenant id {str(declared)[:64]!r} is not usable. Use lower-case letters, "
            "digits, dot, dash or underscore, up to 64 characters.",
        )
    return value


async def _feed_kind_of(db: DBSession, tenant_id: str) -> str | None:
    """This tenant's declared feed kind, or None when there is no row yet.

    `None` rather than the default string, so the caller can tell "no tenant
    row" from "a tenant that declares alerts" — `tenant_feed.normalise` maps
    both to `alerts`, but only one of them is a thing somebody decided.

    A tenant provisioned by an arriving alert has no declaration yet and
    therefore gets `alerts`, which is the safe direction: it goes through
    correlation rather than minting a case per row.
    """
    # Imported here, like every other `Tenant` use in this module. The first
    # version relied on a module-level name that does not exist and raised
    # NameError on the ingest path — caught by the suite, not by reading it.
    from app.models.database import Tenant

    return (
        await db.execute(
            select(Tenant.feed_kind).where(Tenant.tenant_id == tenant_id)
        )
    ).scalars().first()


async def _provision_tenant(db: DBSession, tenant_id: str) -> None:
    """Create a tenant the first time alerts arrive for it.

    A new client must not have their alerts refused while someone gets round to
    adding a row — a refused alert is not retried and is simply gone. So the
    first alert for an unknown tenant creates it, and it appears in the client
    selector straight away.

    Marked provisional rather than active, because this row was created by a
    sender naming itself in a URL, not by anyone deciding to onboard a client.
    That distinction is the whole safeguard: a mistyped tenant shows up as an
    obviously unconfigured client holding a handful of alerts, instead of
    quietly becoming a second place real alerts live.

    ON CONFLICT because two alerts for a new client can arrive together, and
    the loser of that race must not fail an alert over a row that now exists.
    """
    from sqlalchemy.dialects.postgresql import insert as pg_insert

    from app.models.database import Tenant

    await db.execute(
        pg_insert(Tenant)
        .values(
            tenant_id=tenant_id,
            name=tenant_id.upper(),
            status=PROVISIONAL,
            notes=(
                "Created automatically on the first alert naming this tenant. "
                "Rename it and set status to 'active' once the client is onboarded."
            ),
        )
        .on_conflict_do_nothing(index_elements=[Tenant.tenant_id])
    )


async def _create_alert_run(
    request: AlertBodyInvestigationCreate,
    db: DBSession,
    identity: dict[str, Any] | None = None,
    declared_via: str = "declared",
) -> dict[str, Any]:
    """
    Queue an investigation for every indicator found in the alert body.

    This is also the ingest endpoint for other platforms: POST the raw alert text
    and either poll the returned `links`, or pass `callback_url` and receive the
    finished report list.

    Nothing is investigated twice. An alert carrying an id we have already run
    (`_id`/`id`/`alert_id` → `external_ref`) comes straight back as that run, at
    any age; an identical alert *body* does too, within the dedupe window. Both
    answer with `deduplicated: true` and a message saying which matched. Only
    failed and cancelled runs are re-run, and `dedupe=false` forces a fresh one.
    """
    settings = get_settings()
    alert_body = _validated_alert_body(request.alert_body)

    # Here, and not in the four routes above, because every one of them funnels
    # through this function — a rescue placed per-route is a list to keep, and
    # the route that gets forgotten is the one an analyst actually uses. It
    # runs before the body is hashed, so re-pasting the same document still
    # deduplicates onto the same run.
    rescued = document_in_text(alert_body)
    if rescued is not None:
        alert_body = rescued["alert_body"]
        request.alert_body = alert_body
        # Only what the sender did not state. An explicit title or external
        # ref is a decision; the document's own values are a fallback.
        for attribute, key in (
            ("title", "title"),
            ("external_ref", "external_ref"),
            ("detection_rule_id", "detection_rule_id"),
            ("detection_rule_name", "detection_rule_name"),
        ):
            if not (getattr(request, attribute, None) or "") and rescued.get(key):
                setattr(request, attribute, rescued[key])
        logger.info(
            "Alert body was a pasted %s document; normalised before extraction",
            "SIEM",
        )

    try:
        callback_url = validate_callback_url(request.callback_url)
    except CallbackUrlError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    body_hash = alert_body_hash(alert_body)
    external_ref = (request.external_ref or "").strip() or None
    dedupe = settings.alert_ingest_dedupe if request.dedupe is None else bool(request.dedupe)
    if dedupe:
        # The sender's own alert id first: it survives re-formatting and added
        # enrichment, which the body hash does not.
        existing = await find_run_by_external_ref(db, external_ref)
        if existing is not None:
            logger.info("Alert ingest deduplicated onto run %s by alert id %s", existing.id, external_ref)
            return _ingest_response(existing, deduplicated=True, deduplicated_by="external_ref")
        existing = await find_duplicate_run(db, body_hash)
        if existing is not None:
            logger.info("Alert ingest deduplicated onto run %s", existing.id)
            return _ingest_response(existing, deduplicated=True, deduplicated_by="alert_body")

    analysed_body = alert_body[:MAX_ANALYSED_ALERT_BODY_CHARS]
    body_truncated_for_analysis = len(alert_body) > len(analysed_body)

    # What the alert *is*, as opposed to what it contains. Two things read this:
    # an `alert` exclusion matches on these fields, and correlation groups on
    # the entity they yield.
    #
    # The submitted values win; the body is only read when they are absent, so
    # an analyst who names the rule is never overridden by a parse of the text.
    recovered_rule = rule_from_pasted_body(alert_body)
    rule_id = (
        (request.detection_rule_id or "").strip()
        or (recovered_rule.get("detection_rule_id") or "").strip()
        or None
    )
    rule_name = (
        (request.detection_rule_name or "").strip()
        or (recovered_rule.get("detection_rule_name") or "").strip()
        or None
    )
    alert_fields = extract_alert_fields(
        analysed_body, rule_id=rule_id, rule_name=rule_name
    )
    # What the alert is about, beside the rule that carried it. A generic base
    # rule — 1002, 81640 — describes nothing about the alert and is shared by
    # detections with nothing in common, so the rule alone cannot be the
    # identity of what fired.
    detection_name = detection_name_of(analysed_body)
    entity_host, entity_user = entity_of(alert_fields)
    alert_source = source_of(alert_fields, declared=(request.source or "").strip() or None)
    alert_client = client_of(alert_fields, declared=(request.client or "").strip() or None)
    # Provisional: what the PAYLOAD says. The tenant's own declaration is
    # applied after `resolve_for_ingest` below, because the tenant is not known
    # until then — see the comment there.
    alert_kind = "incident" if is_pre_correlated(alert_fields) else "alert"
    # Falls back to now(): the run's own created_at is not assigned until the
    # row is flushed, and "when we received it" is the same instant.
    event_time = event_time_of(analysed_body, fallback=datetime.now(timezone.utc))

    matcher = await load_matcher(db)
    suppression = matcher.match_alert(alert_fields)

    extraction = extract_alert_indicators(analysed_body, max_indicators=request.max_indicators)
    excluded_total = await _apply_exclusions(db, extraction, matcher=matcher)

    if suppression is not None:
        # Suppression removes the spend, never the record. The run is still
        # created, still carries its entity and timestamp, and still counts
        # towards a correlation window — because the alert an analyst muted as
        # routine is exactly the one that turns out to be step one of a chain,
        # and a dropped alert cannot be counted later. The rule this silences
        # produced 173 malicious verdicts alongside its noise.
        logger.info(
            "Alert matched suppression %s — recording without collector spend",
            suppression.get("id"),
        )
        for indicator in extraction.get("indicators") or []:
            indicator["investigable"] = False
        extraction["investigable_total"] = 0
    await _attach_prior_investigations(db, extraction["indicators"])
    # Endpoint telemetry (Sysmon/EDR) is worth a run on its own: the process
    # behaviour is the evidence even when there is nothing to look up.
    endpoint_events = parse_endpoint_events(analysed_body)
    # An alert with no extractable indicator is still an alert. It has a raw log
    # line, a host, a user, a file, a signature name — everything an analyst
    # reads first and most of what decides the verdict. This used to answer 422
    # "nothing to investigate", which threw away every one of those: a generic
    # AV detection on a signed OS binary, or a connection between two internal
    # addresses, arrived as a refusal rather than an assessment.
    #
    # The only genuinely empty case — no payload at all — is already refused by
    # _validated_alert_body above, which is where that check belongs.

    # Whose alert this is, decided before the row exists. Refuses rather than
    # guesses: a credential that names a tenant it does not hold is rejected,
    # and one that names none is accepted only under the configured legacy
    # grant. See services/tenant_scope.resolve_for_ingest.
    # Shape-checked before anything else looks at it: this value arrives in a
    # URL and may create a row, so a malformed one is refused outright.
    declared_tenant = _validated_tenant_id(getattr(request, "tenant_id", None))
    configured = await _active_tenant_ids(db)
    # A tenant nobody has configured yet is allowed *through* the check here so
    # that resolve_for_ingest can still authorise it — an API key that does not
    # hold it is refused below, and only then is a row created. Creating first
    # would let a caller mint tenants it is not allowed to submit for.
    permitted = configured if not declared_tenant else tuple({*configured, declared_tenant})

    assignment = tenant_scope.resolve_for_ingest(
        identity=identity,
        declared=declared_tenant or None,
        # Only the network-trusted path reads these, and only to apply the same
        # marker rule the historical migration used.
        alert_body=alert_body,
        alert_source=alert_source,
        alert_client=alert_client,
        # So the marker rule can tell whether it still identifies anybody.
        known_tenants=permitted,
        declared_via=declared_via,
    )

    # The sender named a client we have never seen, and was allowed to. Create
    # it rather than refuse the alert: a refused alert is not retried, and a new
    # client's first alerts are exactly the ones worth keeping.
    if assignment.tenant_id and assignment.tenant_id not in configured:
        await _provision_tenant(db, assignment.tenant_id)
        logger.info(
            "Provisioned tenant %r from an incoming alert (assignment=%s)",
            assignment.tenant_id, assignment.assignment,
        )

    # **The tenant's own declaration, applied here because the tenant is not
    # known until `resolve_for_ingest` above has run.**
    #
    # `is_pre_correlated` asks whether the payload LOOKS pre-correlated, and
    # for these senders it cannot: measured across all 111 lin/pov/boc runs,
    # neither `entity_type` nor `event_count` is present on a single one. The
    # feed is an incident feed and the payload does not say so, so the fact is
    # read from `tenants.feed_kind` where whoever configured the feed put it.
    #
    # Only ever an upgrade. A payload that declared itself pre-correlated is
    # not demoted because its tenant is an `alerts` feed — the sender knows
    # something about that specific payload that the feed-level setting does
    # not.
    if alert_kind != "incident" and assignment.tenant_id:
        if tenant_feed.emits_incidents(
            await _feed_kind_of(db, assignment.tenant_id)
        ):
            alert_kind = "incident"

    run = AlertBodyInvestigationRun(
        title=_run_title(request.title, alert_body),
        tenant_id=assignment.tenant_id,
        tenant_assignment=assignment.assignment,
        alert_body=alert_body,
        context=(request.context or "").strip() or None,
        status="queued",
        indicator_count=extraction["total"],
        alert_body_hash=body_hash,
        external_ref=external_ref,
        detection_rule_id=(rule_id or "")[:120] or None,
        detection_rule_name=(rule_name or "")[:512] or None,
        detection_name=detection_name,
        entity_host=entity_host,
        entity_user=entity_user,
        alert_source=alert_source,
        alert_client=alert_client,
        alert_kind=alert_kind,
        event_time=event_time,
        callback_url=callback_url,
        result_json={
            "schema_version": ALERT_REPORT_SCHEMA_VERSION,
            "source": "alert_body",
            "status": "queued",
            "external_ref": external_ref,
            # Who submitted this: `user` for a signed-in analyst in the UI,
            # `api_key` for another platform posting over the ingest routes.
            # Recorded because the two are the same pipeline but not the same
            # decision — one is high-volume and mostly noise, the other was
            # chosen by a person — and nothing downstream could tell them
            # apart, which is what made "a cheaper model for ingested alerts"
            # unexpressible. Null where no identity reached the handler, which
            # is the in-process path; absent is not the same as `api_key`.
            "submitted_by_kind": (
                str((identity or {}).get("kind") or "") or None
            ),
            # Said out loud rather than left to be inferred: an analyst reading
            # a report on a 40 MB log needs to know which part of it was read.
            # Recorded so a silenced alert is visible rather than merely absent.
            # An exclusion nobody can see the effect of is how a real detection
            # stays muted for a year.
            "suppressed_by_exclusion": (
                {
                    "exclusion_id": str(suppression.get("id")),
                    "reason": suppression.get("reason"),
                    "match_fields": suppression.get("match_fields"),
                }
                if suppression is not None
                else None
            ),
            "alert_fields": alert_fields,
            "entity": {"host": entity_host, "user": entity_user},
            "alert_source": alert_source,
            "alert_client": alert_client,
            "alert_kind": alert_kind,
            "event_time": event_time.isoformat() if event_time else None,
            "alert_body_chars": len(alert_body),
            "analysed_body_chars": len(analysed_body),
            "alert_body_truncated_for_analysis": body_truncated_for_analysis,
            "extraction": {
                "counts": extraction["counts"],
                "total": extraction["total"],
                "investigable_total": extraction["investigable_total"],
                "excluded_total": excluded_total,
                "truncated": extraction["truncated"],
                "dropped": extraction["truncated_count"],
                "characters": extraction["characters"],
                "max_indicators": request.max_indicators,
            },
            "indicator_reports": [],
            "reports": [],
        },
    )
    db.add(run)
    await db.commit()
    await db.refresh(run)

    try:
        task = run_alert_body_investigation_task.delay(
            str(run.id),
            requested_collectors=request.requested_collectors,
            max_indicators=request.max_indicators,
            run_ip_lookup=request.run_ip_lookup,
            run_ai=request.run_ai,
            include_raw_evidence=request.include_raw_evidence,
            reuse_prior_investigations=request.reuse_prior_investigations,
            spawn_investigations=request.spawn_investigations,
        )
        # The dispatch options are stored, not just the task id: if the worker
        # dies mid-run the recovery sweeper has to re-queue this run exactly as
        # it was first sent, and nothing else records what was asked for.
        run.result_json = {
            **(run.result_json or {}),
            "task_id": task.id,
            "dispatch_options": {
                "requested_collectors": request.requested_collectors,
                "max_indicators": request.max_indicators,
                "run_ip_lookup": request.run_ip_lookup,
                "run_ai": request.run_ai,
                "include_raw_evidence": request.include_raw_evidence,
                "reuse_prior_investigations": request.reuse_prior_investigations,
                "spawn_investigations": request.spawn_investigations,
            },
        }
        await db.commit()
    except Exception as exc:
        run.status = "failed"
        run.result_json = {
            **(run.result_json or {}),
            "status": "failed",
            "error": f"Queue dispatch failed: {type(exc).__name__}: {exc}",
        }
        await db.commit()
        logger.exception("Failed to queue alert-body investigation %s", run.id)
        raise HTTPException(status_code=500, detail="Failed to enqueue alert investigation.") from exc

    return _ingest_response(run, deduplicated=False, indicators=extraction["indicators"])


def _parse_moment(value: str | None) -> datetime | None:
    """An ISO-8601 instant from a query string, or None.

    A bare date is read as midnight UTC, so `since=2026-10-07` means the whole
    day; a full stamp is honoured to the minute. A naive stamp is read as UTC,
    because every other time in this platform is.
    """
    text = str(value or "").strip()
    if not text:
        return None
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


@router.get("")
async def list_alert_investigations(
    request: Request,
    db: DBSession,
    # `Annotated[..., Query(...)]` with a real default, never `= Query(...)`.
    #
    # Both spellings give FastAPI the same validation over HTTP. They differ
    # for anything that calls this function directly — the service tests, and
    # the scheduled jobs — because `= Query(...)` makes the *default* a Query
    # instance rather than the value it describes. It is truthy and it is not
    # a str or an int, so "the caller passed nothing" silently becomes "the
    # caller passed an object", and the body then takes the branch meant for
    # a supplied argument.
    #
    # Three times in this file now: six log-context tests, then the window
    # below, then `search`, which raised AttributeError on `.strip()` the
    # first time anything called this in process. Annotated removes the trap
    # instead of asking the next person to remember it.
    limit: Annotated[int, Query(ge=1, le=100)] = 20,
    offset: Annotated[int, Query(ge=0)] = 0,
    search: str | None = None,
    verdict: str | None = None,
    # When the alert happened, not when we were told. An alert replayed from a
    # backlog belongs in the window it occurred in, which is the window an
    # analyst is thinking about.
    #
    # ISO-8601, so a bare date is midnight UTC and a full stamp is a minute —
    # "between 14:05 and 14:20 yesterday" is a real question on a busy estate
    # and a date-only control cannot ask it.
    since: str | None = None,
    until: str | None = None,
    hours: int | None = None,
    tenant: Annotated[
        str | None,
        Query(description="Narrow to one tenant, or '__unassigned__'. Omit for every tenant you may see."),
    ] = None,
) -> dict[str, Any]:
    # The body is deferred, not selected. _list_item never reads it, and now
    # that any size is accepted a page of 25 rows would otherwise detoast 25
    # arbitrarily large logs to render a list that shows none of them.
    query = select(AlertBodyInvestigationRun).options(defer(AlertBodyInvestigationRun.alert_body))
    count_query = select(func.count(AlertBodyInvestigationRun.id))

    # Before any other filter, and applied to the count as well as the page:
    # a total that counts rows the caller may not open leaks how many there are.
    try:
        scope = tenant_scope.requested_scope(tenant_scope.scope_of(_identity(request)), tenant)
    except tenant_scope.TenantForbidden as exc:
        raise HTTPException(403, str(exc)) from None
    query = tenant_scope.apply(query, AlertBodyInvestigationRun.tenant_id, scope)
    count_query = tenant_scope.apply(count_query, AlertBodyInvestigationRun.tenant_id, scope)

    normalized_search = (search or "").strip()
    if normalized_search:
        pattern = f"%{normalized_search}%"
        clause = or_(
            AlertBodyInvestigationRun.title.ilike(pattern),
            AlertBodyInvestigationRun.alert_body.ilike(pattern),
        )
        query = query.where(clause)
        count_query = count_query.where(clause)

    normalized_verdict = (verdict or "").strip().lower()
    if normalized_verdict and normalized_verdict != "all":
        clause = AlertBodyInvestigationRun.overall_verdict == normalized_verdict
        query = query.where(clause)
        count_query = count_query.where(clause)

    # The window. An explicit range wins over a preset: an analyst who typed
    # dates means them, and silently combining the two would answer a question
    # nobody asked.
    occurred = func.coalesce(
        AlertBodyInvestigationRun.event_time, AlertBodyInvestigationRun.created_at
    )
    start = _parse_moment(since)
    end = _parse_moment(until)
    if start is None and end is None and isinstance(hours, int) and hours > 0:
        # Bounded here rather than by Query, so the validation holds for every
        # caller and not only for one arriving over HTTP. Two years, matching
        # the Cases window.
        start = datetime.now(timezone.utc) - timedelta(hours=min(int(hours), 17_520))
    for clause in (
        occurred >= start if start is not None else None,
        occurred <= end if end is not None else None,
    ):
        if clause is not None:
            query = query.where(clause)
            count_query = count_query.where(clause)

    rows = (
        (
            await db.execute(
                query.order_by(AlertBodyInvestigationRun.created_at.desc()).limit(limit).offset(offset)
            )
        )
        .scalars()
        .all()
    )
    total = int((await db.execute(count_query)).scalar() or 0)
    return {
        "items": [_list_item(row) for row in rows],
        "total": total,
        "limit": limit,
        "offset": offset,
        "scope": scope.describe(),
        # What this caller may actually pick. An all-tenants identity carries an
        # *empty* tenant_ids — "everything" is not a list — so a selector built
        # from the scope alone offered internal staff no client to choose. The
        # server names the options, because it is the only side that can.
        "available_tenants": await _selectable_tenants(db, request),
    }


async def _selectable_tenants(db: DBSession, request: Request | None) -> list[dict[str, Any]]:
    """The tenants this caller may filter to, with how many runs each holds.

    Counts come from the same scoped query the list uses, so a client-restricted
    caller cannot learn another client's volume from the selector — the one
    place a count would otherwise leak after the list itself was locked down.
    """
    from app.models.database import Tenant

    scope = _scope(request)
    rows = (await db.execute(select(Tenant).order_by(Tenant.name))).scalars().all()

    counts_stmt = tenant_scope.apply(
        select(AlertBodyInvestigationRun.tenant_id, func.count(AlertBodyInvestigationRun.id))
        .group_by(AlertBodyInvestigationRun.tenant_id),
        AlertBodyInvestigationRun.tenant_id,
        scope,
    )
    counts = {tid: int(n) for tid, n in (await db.execute(counts_stmt)).all()}

    options = [
        {
            "tenant_id": row.tenant_id,
            # Says so in the one place a person looks. A tenant created by an
            # incoming alert has a name nobody chose and a client nobody has
            # confirmed; that is worth seeing before its alerts are worked.
            "name": (
                f"{row.name} — new, not yet onboarded"
                if row.status == PROVISIONAL else row.name
            ),
            "status": row.status,
            "provisional": row.status == PROVISIONAL,
            "run_count": counts.get(row.tenant_id, 0),
        }
        for row in rows
        if scope.may_read(row.tenant_id)
    ]
    if scope.include_unassigned:
        options.append({
            "tenant_id": tenant_scope.UNASSIGNED,
            "name": "Unassigned (legacy)",
            "status": "legacy",
            "run_count": counts.get(None, 0),
        })
    return options


@router.get("/{run_id}/falcon")
async def get_run_falcon(
    run_id: uuid.UUID,
    db: DBSession,
    days: int = Query(default=30, ge=1, le=90),
    request: Request = None,  # type: ignore[assignment]
) -> dict[str, Any]:
    """What this tenant's CrowdStrike Falcon knows about the host in this alert.

    Two sections that fail differently, and the difference is the point:

    * **coverage** — is there a sensor on this host? The Devices API validates
      `hostname` (an unknown field is a 400), so an empty result is a real
      negative: no EDR on a host that is generating alerts. That is a finding.
    * **detections** — the Alerts API does *not* validate field names; it
      answers 200 with zero resources. So its negative is withheld unless the
      standing field control has passed.

    An alert with no `entity_host` gets `cannot_join`, never `unmanaged`. A
    missing join key and a missing sensor are opposite findings.
    """
    import asyncio

    from app.integrations import falcon_client as falcon
    from app.services import falcon_host_panel_service as panel
    from app.services import integration_credential_service as creds

    run = await db.get(AlertBodyInvestigationRun, run_id)
    if run is None:
        raise HTTPException(404, "Alert investigation not found")
    tenant_scope.assert_can_read(_scope(request), run.tenant_id)

    tenant = str(run.tenant_id or "").strip()
    host = str(getattr(run, "entity_host", "") or "").strip()

    if not tenant:
        # No tenant, no per-tenant credential. Never another tenant's: that is
        # the cross-tenant read the credential design exists to prevent.
        return {
            "run_id": str(run_id), "hostname": host or None,
            "coverage": panel.unjoinable(
                "this alert carries no tenant, so no per-tenant Falcon "
                "credential could be selected and no request was made.",
                hostname=host or None),
            "detections": panel.unjoinable(
                "this alert carries no tenant.", hostname=host or None),
            "window_days": days,
        }
    if not host:
        out = panel.panel(hostname=None, device=None, detections=[],
                          control=None)
        out["run_id"] = str(run_id)
        out["tenant_id"] = tenant
        return out

    try:
        opened = await asyncio.to_thread(creds.open_for_tenant_sync, tenant, "falcon")
    except creds.IntegrationNotConfigured:
        return {
            "run_id": str(run_id), "tenant_id": tenant, "hostname": host,
            "window_days": days,
            "coverage": absence.absent(
                absence.CHECK_FAILED,
                f"CrowdStrike Falcon is not configured for this customer, so "
                f"no request was made. An unconfigured EDR is an absence — "
                f"not a host the EDR has nothing on.",
                raw="not_configured",
            ).as_json(),
            "detections": absence.absent(
                absence.CHECK_FAILED,
                "Falcon is not configured for this customer.",
                raw="not_configured",
            ).as_json(),
        }

    try:
        raw = await asyncio.to_thread(
            falcon.lookup_host,
            hostname=host, client_id=opened.client_id,
            client_secret=opened.client_secret, config=opened.config,
            days=days, row_cap=panel.DETECTION_ROW_CAP,
        )
    except Exception as exc:  # noqa: BLE001
        # Redacted at the source and again here. A credential or scope failure
        # must never render as "the EDR has nothing on this host".
        reason = falcon._redact(exc)
        return {
            "run_id": str(run_id), "tenant_id": tenant, "hostname": host,
            "window_days": days,
            "coverage": absence.absent(
                absence.CHECK_FAILED,
                f"The Falcon query did not complete ({type(exc).__name__}: "
                f"{reason}), so whether this host has a sensor is unknown.",
            ).as_json(),
            "detections": absence.absent(
                absence.CHECK_FAILED,
                f"The Falcon query did not complete ({type(exc).__name__}).",
            ).as_json(),
        }

    out = panel.panel(
        hostname=raw["hostname"], device=raw["device"],
        detections=raw["detections"], control=raw["control"],
        truncated_at=raw.get("truncated_at"),
        population=raw.get("detections_total"),
        incomplete_reason=raw.get("detections_incomplete_reason"),
        superseded=raw.get("superseded_devices"),
        retention=raw.get("retention"),
        enrolment_floor=raw.get("enrolment_floor"),
        requested_days=days,
    )
    out["run_id"] = str(run_id)
    out["tenant_id"] = tenant
    return out


@router.get("/{run_id}/case")
async def get_run_case(
    run_id: uuid.UUID,
    db: DBSession,
    hours: int = Query(default=48, ge=1, le=720),
    request: Request = None,  # type: ignore[assignment]
) -> dict[str, Any]:
    """
    The correlated case this alert belongs to, or nothing.

    An analyst reading one alert has no way to know it is the third detection on
    that machine tonight, and that is the fact which changes what they do next.
    """
    scope = _scope(request)
    run = await db.get(AlertBodyInvestigationRun, run_id)
    if run is None:
        raise HTTPException(404, "Alert investigation not found")
    tenant_scope.assert_can_read(scope, run.tenant_id)

    case = await case_for_run(db, run_id, scope=_scope(request), hours=hours)
    if case is not None:
        # Correlation partitions on source and client, not on tenant, so a case
        # is *not* guaranteed to be single-tenant. Members the caller may not
        # read are removed and counted rather than shown, because a case whose
        # member list silently shrinks reads as a smaller incident.
        members = case.get("alerts") or []
        visible, hidden = [], 0
        if scope.is_restricted and members:
            ids = [uuid.UUID(str(m["run_id"])) for m in members if m.get("run_id")]
            rows = (await db.execute(
                select(AlertBodyInvestigationRun.id, AlertBodyInvestigationRun.tenant_id)
                .where(AlertBodyInvestigationRun.id.in_(ids))
            )).all()
            tenants = {str(r[0]): r[1] for r in rows}
            for member in members:
                if scope.may_read(tenants.get(str(member.get("run_id")))):
                    visible.append(member)
                else:
                    hidden += 1
            case["alerts"] = visible
            case["members_outside_your_tenants"] = hidden
    if case is not None:
        # The union of every member's log window, deduplicated. Reads rows this
        # platform already stored, so it costs nothing against the log cluster
        # and cannot fail the case view if that cluster is down.
        from sqlalchemy.orm import Session as _SyncSession

        from app.db.session import sync_engine
        from app.services import alert_log_context_store as _log_store

        def _attach() -> dict[str, Any]:
            with _SyncSession(sync_engine) as sync_db:
                return _log_store.attach_to_case(sync_db, case)

        try:
            case = await run_in_threadpool(_attach)
        except Exception as exc:  # noqa: BLE001 — enrichment never fails the view
            logger.warning("Case log context unavailable for run %s: %s", run_id, exc)
    return {"case": case}


@router.get("/{run_id}/logs")
async def get_run_logs(
    run_id: uuid.UUID,
    db: DBSession,
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    q: str | None = Query(default=None, description="Substring match over message, rule, device, user."),
    device: str | None = Query(default=None),
    user: str | None = Query(default=None),
    rule_id: str | None = Query(default=None),
    min_level: int | None = Query(default=None, ge=0, le=16),
    side: str | None = Query(default=None, description="before | after | all"),
    only_relevant: bool = Query(
        default=False,
        description="Only the events the ranking judged relevant. Advice, not a verdict.",
    ),
    request: Request = None,  # type: ignore[assignment]
) -> dict[str, Any]:
    """Every log event retrieved around this alert, for an analyst to read.

    Served from this platform's own store rather than from the log cluster: they
    were fetched once, when the alert was analysed, and re-reading the cluster
    on every page load would be slower and would return a different answer as
    indices roll over.

    Deliberately *not* limited to what was sent to the model. The set an analyst
    inspects is the full retrieval; the AI context is a ranked subset of it, and
    `sent_to_ai` marks which events were in that subset so the two can be
    compared rather than confused.
    """
    run = await db.get(AlertBodyInvestigationRun, run_id)
    if run is None:
        raise HTTPException(404, "Alert investigation not found")
    tenant_scope.assert_can_read(_scope(request), run.tenant_id)

    from sqlalchemy.orm import Session as _SyncSession

    from app.db.session import sync_engine
    from app.services import alert_log_context_store as _log_store

    alert_time = run.event_time
    _selection = _log_selection(run.result_json)
    relevant_refs = set(_selection.get("relevant_refs") or _selection.get("selected_refs") or [])
    sent_refs = set(_selection.get("sent_refs") or [])

    def _matches(event: dict[str, Any]) -> bool:
        if only_relevant and event.get("key") not in relevant_refs:
            return False
        if device and str((event.get("agent") or {}).get("name") or "").casefold() != device.casefold():
            return False
        if user:
            users = [str(u).casefold() for u in (event.get("users") or [])]
            if not any(user.casefold() in u for u in users):
                return False
        rule = event.get("rule") or {}
        if rule_id and str(rule.get("id") or "") != str(rule_id):
            return False
        if min_level is not None:
            try:
                if int(rule.get("level") or 0) < min_level:
                    return False
            except (TypeError, ValueError):
                return False
        if side in ("before", "after") and alert_time is not None:
            stamp = _event_time(event)
            if stamp is None:
                return False
            delta = (stamp - alert_time).total_seconds()
            if side == "before" and delta > 0:
                return False
            if side == "after" and delta < 0:
                return False
        if q:
            needle = q.casefold()
            haystack = " ".join(str(x) for x in (
                event.get("full_log") or "",
                rule.get("description") or "",
                (event.get("agent") or {}).get("name") or "",
                " ".join(str(u) for u in (event.get("users") or [])),
                (event.get("process") or {}).get("command_line") or "",
            )).casefold()
            if needle not in haystack:
                return False
        return True

    def _read() -> dict[str, Any]:
        with _SyncSession(sync_engine) as sync_db:
            row = _log_store.for_run(sync_db, run_id)
            payload = _log_store.as_payload(row, include_logs=False)
            events = (row.logs if row else []) or []

            payload["retrieved_total"] = len(events)
            filtered = [e for e in events if _matches(e)]
            page = filtered[offset:offset + limit]
            for event in page:
                # Marked, never filtered away by default: a low rank is not a
                # statement that the event is uninteresting.
                event["relevant"] = event.get("key") in relevant_refs
                event["sent_to_ai"] = event.get("key") in sent_refs
            payload["logs"] = page
            payload["filtered_total"] = len(filtered)
            payload["offset"] = offset
            payload["limit"] = limit
            payload["has_more"] = offset + limit < len(filtered)
            payload["alert_time"] = alert_time.isoformat() if alert_time else None
            payload["relevant_total"] = len(relevant_refs)
            payload["sent_to_ai_total"] = len(sent_refs)
            payload["tenant_id"] = run.tenant_id
            return payload

    return await run_in_threadpool(_read)


# The most relevant events one request will return. The ranking's flagged set
# is bounded by the selection budget — sixteen in the window that prompted
# this — so the cap is a guard against a pathological ranking, not a page size.
_RELEVANT_PAGE_CAP = 500


@router.post("/{run_id}/logs/refresh")
async def refresh_run_logs(
    run_id: uuid.UUID,
    db: DBSession,
    request: Request = None,  # type: ignore[assignment]
) -> dict[str, Any]:
    """Read this alert's logs again, up to now, because the analyst asked.

    The stored set was retrieved once, around the alert, and is deliberately
    not re-read on every page load: the cluster would answer differently each
    time and the page would be slower for it. But the alert's window is ten
    minutes either side of its event time, and by the time somebody opens the
    page that window has usually closed — so the scheduled follow-up has
    nothing left to fetch, while two things may well have happened since.

    The host went on doing things. And a document whose event time fell inside
    the window can be indexed after the window was read — measured on this
    cluster at up to 15.8 seconds, and longer for a source that replays.

    Idempotent. The read starts before the stored high-water mark and
    documents merge on their own `index:id`, so pressing this twice adds
    nothing, and pressing it while the scheduled follow-up is running cannot
    double-count.
    """
    run = await db.get(AlertBodyInvestigationRun, run_id)
    if run is None:
        raise HTTPException(404, "Alert investigation not found")
    tenant_scope.assert_can_read(_scope(request), run.tenant_id)

    from app.tasks.alert_log_followup_task import refresh_now

    outcome = await asyncio.to_thread(refresh_now, run_id)
    if outcome.get("status") == "missing":
        raise HTTPException(
            409,
            "This alert has no stored log context to refresh. It was analysed "
            "without logs — the log cluster was unreachable or the alert named "
            "no entity to filter on.",
        )
    new_logs = int(outcome.get("new_logs") or 0)
    return {
        **outcome,
        # Said in words, because "0" and "we could not look" are different
        # answers and the second one must not read as the first.
        "note": (
            f"{new_logs} new event{'s' if new_logs != 1 else ''} since the last read."
            if new_logs
            else (outcome.get("reason") or "No new events since the last read.")
        ),
    }


@router.get("/{run_id}/logs/context")
async def get_run_log_context(
    run_id: uuid.UUID,
    db: DBSession,
    before: int = Query(default=5, ge=0, le=500),
    after: int = Query(default=5, ge=0, le=500),
    # A plain default, not `Query(default=False)`: FastAPI infers a query
    # parameter for a bare bool either way, but the Query object *is* the
    # default when the function is called directly, and it is truthy — so
    # every direct caller would silently get the narrowed window.
    only_relevant: bool = False,
    request: Request = None,  # type: ignore[assignment]
) -> dict[str, Any]:
    """The alert with the events immediately either side of it.

    `only_relevant` narrows the window to the events the ranking tied to this
    alert, and returns *all* of them rather than a page. Filtering the loaded
    page instead showed "4 of 11 match" when sixteen events were flagged across
    the window — the analyst had to page through 554 events to collect the
    sixteen the platform had already identified, which is the opposite of what
    the control is for. The flagged set is bounded by the ranking, so there is
    no page to walk.

    The shape an analyst actually reads a window in: the alert highlighted in
    place, a handful of events before and after, and the ability to pull in more
    from either end. A flat page of a hundred rows makes you find the alert
    before you can start; this starts where the alert is.

    Anchored on the alert's own OpenSearch document where we have its id —
    `external_ref` is the sender's `_id`, and it is one for 12,450 of 12,470
    stored C00 runs. Where it is missing or the document is not in the window,
    the alert is synthesised as a marker row at its own event time, so the view
    is never anchorless.
    """
    run = await db.get(AlertBodyInvestigationRun, run_id)
    if run is None:
        raise HTTPException(404, "Alert investigation not found")
    tenant_scope.assert_can_read(_scope(request), run.tenant_id)

    from sqlalchemy.orm import Session as _SyncSession

    from app.db.session import sync_engine
    from app.services import alert_log_context_store as _log_store

    _selection = _log_selection(run.result_json)
    # Two different marks. "Relevant" is the ranking's advice and is free;
    # "sent" is what actually reached the provider. An analyst must be able to
    # tell them apart, or they will believe the model read something it did not.
    relevant_refs = set(_selection.get("relevant_refs") or _selection.get("selected_refs") or [])
    sent_refs = set(_selection.get("sent_refs") or [])
    external_ref = str(run.external_ref or "").strip()
    alert_time = run.event_time

    def _read() -> dict[str, Any]:
        with _SyncSession(sync_engine) as sync_db:
            row = _log_store.for_run(sync_db, run_id)
            payload = _log_store.as_payload(row, include_logs=False)
            events = sorted(
                (row.logs if row else []) or [],
                key=lambda e: (str(e.get("timestamp") or ""), str(e.get("key") or "")),
            )
            for event in events:
                event["relevant"] = event.get("key") in relevant_refs
                event["sent_to_ai"] = event.get("key") in sent_refs

            anchor_index = next(
                (i for i, e in enumerate(events) if external_ref and e.get("id") == external_ref),
                None,
            )
            anchor: dict[str, Any]
            if anchor_index is not None:
                anchor = dict(events[anchor_index])
                anchor["is_alert"] = True
                head, tail = events[:anchor_index], events[anchor_index + 1:]
            else:
                # Not in the retrieved set — the alert may have been filtered
                # out by the entity clause, or its id was never recorded. Place
                # a marker at its own time so before/after still mean something.
                anchor = {
                    "key": f"alert:{run_id}",
                    "is_alert": True,
                    "synthetic": True,
                    "timestamp": alert_time.isoformat() if alert_time else None,
                    "agent": {"name": run.entity_host},
                    "users": [run.entity_user] if run.entity_user else [],
                    "rule": {
                        "id": run.detection_rule_id,
                        "description": run.detection_rule_name or run.title,
                    },
                }
                stamp = alert_time.isoformat() if alert_time else ""
                split = len([e for e in events if str(e.get("timestamp") or "") <= stamp])
                head, tail = events[:split], events[split:]

            if only_relevant:
                # The anchor stays whatever it is: hiding the alert you opened
                # is never the helpful answer, and it is not "relevant" in the
                # ranking's sense — it is the thing the ranking is about.
                head = [e for e in head if e.get("relevant")]
                tail = [e for e in tail if e.get("relevant")]

            payload["anchor"] = anchor
            if only_relevant:
                # All of them, both sides. Capped at the same bound the paging
                # parameters carry, so a pathological ranking cannot return an
                # unbounded page.
                payload["before"] = head[-_RELEVANT_PAGE_CAP:]
                payload["after"] = tail[:_RELEVANT_PAGE_CAP]
            else:
                payload["before"] = head[-before:] if before else []
                payload["after"] = tail[:after] if after else []
            payload["available_before"] = len(head)
            payload["available_after"] = len(tail)
            payload["retrieved_total"] = len(events)
            payload["relevant_total"] = len(relevant_refs)
            # The whole flagged set, not only the rows on this page: "re-analyse
            # with the relevant events" has to mean all of them, and the view
            # only ever holds a window of ten.
            payload["relevant_refs"] = sorted(relevant_refs)
            payload["sent_to_ai_total"] = len(sent_refs)
            payload["alert_time"] = alert_time.isoformat() if alert_time else None
            payload["tenant_id"] = run.tenant_id
            # So the view can show a selection against the budget it will
            # actually be charged to, rather than against a number the UI
            # invented.
            payload["ai_budget_tokens"] = int(get_settings().alert_log_ai_budget_tokens)
            return payload

    return await run_in_threadpool(_read)


def _deep_investigation_view(
    run_id: uuid.UUID, state: dict[str, Any]
) -> dict[str, Any]:
    """The gathering's state as the panel reads it.

    One function for the POST and the GET. They returned different shapes, and
    the POST's omission of `started`/`finished` is what kept the panel from
    polling at all.

    `started` is explicit rather than left for the caller to infer from a
    missing key — "never run for this alert" and "running, nothing finished
    yet" are different states and both carry an empty query list.
    """
    from app.tasks.deep_investigation_task import COMPLETED, FAILED

    status = state.get("status")
    record = state.get("record") or {}
    return {
        "run_id": str(run_id),
        "started": bool(state),
        "status": status,
        "finished": status in (COMPLETED, FAILED),
        "step": state.get("step"),
        "summary": state.get("summary"),
        "error": state.get("error"),
        "queries": state.get("queries") or [],
        "absences": state.get("absences") or [],
        "selectors": record.get("selectors") or {},
        "event_class": record.get("event_class"),
        "notes": record.get("notes") or [],
        "skipped": record.get("skipped") or [],
        # What the stage did with the events afterwards: whether it pinned the
        # ranking and sent the alert back for analysis with the logs in
        # context, or why it did not. Without it a reader sees the report
        # change and cannot tell what changed it.
        "reanalysis": state.get("reanalysis") or None,
        "requested_at": state.get("requested_at"),
        "completed_at": state.get("completed_at"),
    }


@router.post("/{run_id}/deep-investigation")
async def start_deep_investigation(
    run_id: uuid.UUID,
    db: DBSession,
    request: Request = None,  # type: ignore[assignment]
) -> dict[str, Any]:
    """Gather estate context for this alert, recording every query asked.

    On demand rather than on ingest: the stage costs several SIEM queries and
    a model call per alert, and this deployment holds 27,468 runs for one
    client. The analyst looking at an alert is the one who knows it is worth
    the spend.

    Idempotent while it is running — a second press returns the state of the
    first rather than queueing a second pass over the same window.
    """
    from app.tasks.deep_investigation_task import (
        QUEUED, RUNNING, FIELD, run_deep_investigation_task, state_of,
    )

    run = await db.get(AlertBodyInvestigationRun, run_id)
    if run is None:
        raise HTTPException(404, "Alert investigation not found")
    tenant_scope.assert_can_read(_scope(request), run.tenant_id)

    state = state_of(run)
    if state.get("status") in (QUEUED, RUNNING):
        return {"already_running": True, **_deep_investigation_view(run_id, state)}

    result = dict(run.result_json or {})
    result[FIELD] = {
        "status": QUEUED,
        "step": "queued",
        "queries": [],
        "requested_at": datetime.now(timezone.utc).isoformat(),
    }
    run.result_json = result
    await db.commit()

    run_deep_investigation_task.delay(str(run_id))
    # The same shape the GET returns, via the same function. Hand-building a
    # reply here is what broke the panel: it carried neither `started` nor
    # `finished`, so a caller that polls while `started && !finished` — the
    # obvious reading of the GET contract — stopped before its first poll and
    # showed "not run for this alert" over a gathering that was running.
    return {
        "already_running": False,
        **_deep_investigation_view(run_id, state_of(run)),
    }


@router.get("/{run_id}/deep-investigation")
async def get_deep_investigation(
    run_id: uuid.UUID,
    db: DBSession,
    request: Request = None,  # type: ignore[assignment]
) -> dict[str, Any]:
    """Where the gathering has got to, and every query it has asked.

    Deliberately small and safe to poll: the queries carry counts and reasons,
    never the events themselves, so this does not grow with the size of the
    window being read.

    `started` is explicit rather than left for the caller to infer from a
    missing key — "never run for this alert" and "running, nothing finished
    yet" are different states and both return an empty query list.
    """
    from app.tasks.deep_investigation_task import state_of

    run = await db.get(AlertBodyInvestigationRun, run_id)
    if run is None:
        raise HTTPException(404, "Alert investigation not found")
    tenant_scope.assert_can_read(_scope(request), run.tenant_id)

    return _deep_investigation_view(run_id, state_of(run))


@router.get("/{run_id}/analysis-status")
async def get_analysis_status(
    run_id: uuid.UUID,
    db: DBSession,
    request: Request = None,  # type: ignore[assignment]
) -> dict[str, Any]:
    """Where a re-analysis has got to, and its result once it has one.

    Deliberately small. The run detail endpoint hydrates every spawned
    investigation, which is the wrong thing to fetch every three seconds while
    a progress bar is ticking.
    """
    run = await db.get(AlertBodyInvestigationRun, run_id)
    if run is None:
        raise HTTPException(404, "Alert investigation not found")
    tenant_scope.assert_can_read(_scope(request), run.tenant_id)

    result = run.result_json or {}
    ai_report = result.get("ai_report") or {}
    selection = _log_selection(result)
    requested = result.get("reanalysis") or {}

    status = str(run.status or "")
    return {
        "run_id": str(run_id),
        "status": status,
        # `finished` rather than a status string the caller has to interpret:
        # queued, processing and running all mean "keep waiting", and the set
        # has grown before.
        "finished": status in ("completed", "failed", "cancelled"),
        "completed_at": run.completed_at.isoformat() if run.completed_at else None,
        "overall_verdict": run.overall_verdict,
        "highest_risk_score": run.indicator_risk_score,
        # The analyst-facing report: de-anonymised on purpose, for a person.
        "report_markdown": ai_report.get("report_markdown") or "",
        # When this interpretation was written and what informed it. Without a
        # stamp, an interpretation that has been superseded looks exactly like
        # one that has not, and the only way to tell is to have memorised the
        # previous wording.
        "generated_at": ai_report.get("completed_at"),
        "generation_ms": ai_report.get("duration_ms"),
        "log_events_considered": len(selection.get("sent_refs") or []),
        "log_selection": {
            "events_found": selection.get("events_found"),
            "events_selected": selection.get("events_selected"),
            "events_represented": selection.get("events_represented"),
            "events_omitted": selection.get("events_omitted"),
            "relevant": len(selection.get("relevant_refs") or []),
            "sent": len(selection.get("sent_refs") or []),
            "analyst_pinned": selection.get("analyst_pinned") or [],
            "analyst_pinned_dropped": selection.get("analyst_pinned_dropped") or [],
            # Asked for, and actually sent. They differ whenever no selected
            # event carries the field, and an analyst checking "did the model
            # see the logon id" needs the second list, not the first.
            "extra_fields_requested": selection.get("extra_fields_requested") or [],
            "extra_fields_sent": selection.get("extra_fields_sent") or [],
            "log_filters": selection.get("log_filters") or [],
            # What the prompt block actually cost, not what the ranking's
            # arithmetic came to. `used_tokens` is the budget the *selection*
            # would have spent; reporting it when nothing was sent told an
            # analyst 3,689 tokens had been spent on an empty block.
            "sent_tokens": int(selection.get("digest_tokens") or 0) if selection.get("sent_refs") else 0,
            "ranking_tokens": selection.get("used_tokens"),
            "budget_tokens": selection.get("budget_tokens"),
        },
        "reanalysis": {
            "request_id": requested.get("request_id"),
            "requested_by": requested.get("requested_by"),
            "requested_at": requested.get("requested_at"),
            "pinned_refs": requested.get("pinned_refs") or [],
            "extra_fields": requested.get("extra_fields") or [],
            "log_filters": requested.get("log_filters") or [],
        },
        "previous_analyses": len(result.get("previous_analyses") or []),
        # Whether the re-run reached a different conclusion, stated rather than
        # left for an analyst to infer by re-reading two paragraphs. "The model
        # considered your events and did not change its mind" is a real answer;
        # silence looks like a failure.
        "previous": _previous_analysis(result),
    }


def _previous_analysis(result: dict[str, Any]) -> dict[str, Any] | None:
    history = result.get("previous_analyses") or []
    if not history:
        return None
    last = history[-1] or {}
    current_md = ((result.get("ai_report") or {}).get("report_markdown") or "").strip()
    previous_md = (last.get("report_markdown") or "").strip()
    return {
        "superseded_at": last.get("superseded_at"),
        "by": last.get("by"),
        "verdict": last.get("verdict"),
        "risk_score": last.get("risk_score"),
        "report_markdown": previous_md,
        # None when the earlier text was never stored, so the UI can say "not
        # comparable" instead of claiming the wording is unchanged.
        "interpretation_changed": (None if not previous_md else previous_md != current_md),
    }


# A document field name as OpenSearch spells it: `data.win.eventdata.logonId`.
# Deliberately strict, and deliberately *not* a query input — these names only
# ever project fields out of log records already retrieved and stored. Nothing
# here is ever interpolated into an OpenSearch request, so the rule about not
# accepting index patterns or filters from a caller is not weakened: the caller
# is choosing what to read of what we already hold.
_LOG_FIELD_NAME = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.-]{0,118}$")
_MAX_REQUESTED_FIELDS = 12
_MAX_REQUESTED_FILTERS = 8


def _requested_log_fields(value: Any) -> list[str]:
    """Field names an analyst put on screen, bounded and de-duplicated.

    Bounded because every field is charged to the AI token budget on every
    selected event: an unbounded list would push the events themselves out of
    the request it was meant to enrich.
    """
    if not isinstance(value, list):
        return []
    out: list[str] = []
    for item in value:
        # Only strings. `str(None)` is "None", which matches the pattern and
        # would sit in the requested list as a field that can never resolve.
        if not isinstance(item, str):
            continue
        name = item.strip()
        if _LOG_FIELD_NAME.match(name) and name not in out:
            out.append(name)
        if len(out) >= _MAX_REQUESTED_FIELDS:
            break
    return out


def _requested_log_filters(value: Any) -> list[dict[str, str]]:
    """The analyst's narrowing, as text for the prompt — never as a query.

    The value is whatever they typed, so it is truncated and carried as data.
    The prompt block is fenced and says in as many words that this is the
    analyst's line of enquiry and not an instruction.
    """
    if not isinstance(value, list):
        return []
    out: list[dict[str, str]] = []
    for item in value:
        if not isinstance(item, dict):
            continue
        name = item.get("field")
        text = item.get("value")
        if not isinstance(name, str) or not isinstance(text, str):
            continue
        name, text = name.strip(), text.strip()
        if not _LOG_FIELD_NAME.match(name) or not text:
            continue
        out.append({"field": name, "value": text[:120]})
        if len(out) >= _MAX_REQUESTED_FILTERS:
            break
    return out


@router.post("/{run_id}/reanalyse")
async def reanalyse_with_log_context(
    run_id: uuid.UUID,
    db: DBSession,
    body: dict[str, Any] = Body(default_factory=dict),
    request: Request = None,  # type: ignore[assignment]
) -> dict[str, Any]:
    """Run the analyst again over the completed log context, or over chosen events.

    Explicitly requested, never automatic. Two reasons it is a button rather
    than a trigger: a model call per completed window is a real cost at this
    volume, and re-analysis rewrites the run payload — which is how a CAPE
    report written into an investigation's evidence was lost. The previous
    analysis is kept under `previous_analyses` rather than replaced.

    `pinned_refs` are `index:id` values an analyst picked from the log view.
    They are placed in the context first, ahead of anything the ranking chose.
    """
    run = await db.get(AlertBodyInvestigationRun, run_id)
    if run is None:
        raise HTTPException(404, "Alert investigation not found")
    scope = _scope(request)
    tenant_scope.assert_can_read(scope, run.tenant_id)

    identity = _identity(request)
    if not identity or identity.get("kind") != "user":
        raise HTTPException(403, "Re-analysis is an analyst action and needs a signed-in account.")

    pinned = [str(r) for r in (body.get("pinned_refs") or []) if str(r).strip()][:50]
    extra_fields = _requested_log_fields(body.get("extra_fields"))
    log_filters = _requested_log_filters(body.get("filters"))

    from app.tasks.alert_body_task import run_alert_body_investigation_task

    # Preserved before the re-run overwrites it. The arithmetic — keeping the
    # superseded verdict, recording the request — lives in the service because
    # the gathering task stages a re-analysis the same way, and a second copy
    # here is the one that would go stale.
    existing, request_id = alert_reanalysis.stage(
        run.result_json,
        pinned_refs=pinned,
        requested_by=str(identity.get("username") or "unknown"),
        reason="reanalysis with log context",
        extra_fields=extra_fields,
        log_filters=log_filters,
    )
    previous_completed_at = run.completed_at.isoformat() if run.completed_at else None

    run.result_json = existing
    run.status = "queued"
    run.completed_at = None
    await db.commit()

    run_alert_body_investigation_task.delay(str(run_id))
    return {
        "run_id": str(run_id),
        "status": "queued",
        "pinned_refs": pinned,
        "extra_fields": extra_fields,
        "log_filters": log_filters,
        "request_id": request_id,
        # So a caller polling for the result can tell a fresh answer from the
        # one that was already on screen. Without it the first poll could land
        # on the previous completed state and present the old verdict as the
        # new one — instant, identical, and wrong.
        "previous_completed_at": previous_completed_at,
        "budget_tokens": int(get_settings().alert_log_ai_budget_tokens),
        "note": (
            f"Re-analysis queued with {len(pinned)} selected event(s). "
            "They are placed in the context first, ahead of anything the ranking chose; "
            "any that do not fit the token budget are reported on the finished analysis. "
            "The previous verdict is kept under previous_analyses."
            if pinned else
            "Re-analysis queued. The previous verdict is kept under previous_analyses."
        ),
    }


def _event_time(event: dict[str, Any]):
    from datetime import datetime as _dt

    raw = str(event.get("timestamp") or "").strip()
    if not raw:
        return None
    raw = raw.replace("Z", "+00:00")
    if re.search(r"[+-]\d{4}$", raw):
        raw = raw[:-5] + raw[-5:-2] + ":" + raw[-2:]
    try:
        parsed = _dt.fromisoformat(raw)
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


@router.get("/{run_id}/suppression-candidate")
async def get_suppression_candidate(
    run_id: uuid.UUID,
    db: DBSession,
    # Scoping reads this, and without it the handler raised NameError on every
    # call — the route had never been exercised, by a test or by the UI.
    request: Request = None,  # type: ignore[assignment]
) -> dict[str, Any]:
    """
    The fields this alert could be suppressed on, and a proposed selection.

    Suppression has to be narrower than the rule. Rule 1002 accounts for 68% of
    this deployment's alerts and produced 173 malicious verdicts among them, so
    "mute the rule" is both the obvious action and the wrong one. The proposal
    therefore names the rule *and* the agent *and* the event shape — enough that
    the same rule from another machine is still investigated.

    Nothing is created here. The analyst sees exactly which conditions they are
    about to commit to before anything is silenced.
    """
    run = await db.get(AlertBodyInvestigationRun, run_id)
    if run is None:
        raise HTTPException(404, "Alert investigation not found")
    tenant_scope.assert_can_read(_scope(request), run.tenant_id)

    stored = (run.result_json or {}).get("alert_fields")
    fields = dict(stored) if isinstance(stored, dict) and stored else extract_alert_fields(
        run.alert_body or "",
        rule_id=run.detection_rule_id,
        rule_name=run.detection_rule_name,
    )
    # What the alert is, which is the thing worth suppressing. Suppressing the
    # carrier rule instead silences everything that rule carries: rule 1002
    # holds "Disable Or Stop Services" and "Shell Execution Of Process Located
    # In Tmp Directory", and muting it mutes both.
    if run.detection_name and not fields.get("detection_name"):
        fields["detection_name"] = run.detection_name

    available = [
        {
            "field": name,
            "value": fields[name],
            # Severity is the sender's own opinion, and this deployment has
            # alerts arriving High that resolve benign — so it is wrong in at
            # least one direction. Offered, but never proposed on its own.
            "severity_only": name in SEVERITY_ONLY_FIELDS,
        }
        for name in SUPPRESSIBLE_FIELDS
        if fields.get(name)
    ]

    # The proposal: what the alert is, where it came from, and what kind of
    # event it was. Identity before severity, and never severity alone.
    preferred = [
        f for f in ("detection_name", "rule_id", "agent", "event_id", "event_name")
        if fields.get(f)
    ]
    if len(preferred) < 2:
        preferred = [f["field"] for f in available if not f["severity_only"]][:3]

    return {
        "run_id": str(run.id),
        "title": run.title,
        "fields": available,
        "proposed": {name: fields[name] for name in preferred if fields.get(name)},
        "entity": {"host": run.entity_host, "user": run.entity_user},
        "already_suppressed": bool((run.result_json or {}).get("suppressed_by_exclusion")),
    }


@router.get("/{run_id}/correlation-graph")
async def get_run_correlation_graph(
    db: DBSession,
    run_id: str = FastAPIPath(...),
    hours: int = Query(
        default=CORRELATION_GRAPH_DEFAULT_HOURS,
        ge=1,
        le=CORRELATION_GRAPH_MAX_HOURS,
        description="How far either side of the alert to look for related alerts.",
    ),
    scope: str = Query(
        default="all",
        pattern="^(all|alert)$",
        description="all: this alert and its neighbours. alert: this alert alone.",
    ),
    request: Request = None,  # type: ignore[assignment]
) -> dict[str, Any]:
    """This alert drawn as what happened: entities, not alerts.

    The alert page already shows the alert; what it cannot show is the shape of
    the thing the alert is a fragment of, because that only appears when two
    observations collapse onto one node. This serves the entity model for this
    run together with the alerts around it on the same host, assembled through
    the same merge rules the case graph uses.

    Read entirely from this platform's own materialised rows: no alert body is
    parsed and the log cluster is not touched, so the page cannot fail when
    that cluster is down and cannot return a different answer tomorrow.

    Scoped to the caller's tenants like every other single-run endpoint, and
    the neighbour selection is pinned to the run's own tenant inside the
    service — an unpinned host-name match on a shared hostname would draw
    another customer's alerts onto this page.
    """
    run = await _get_run_scoped(db, run_id, request)
    return await build_correlation_graph(db, run, hours=hours, scope=scope)


@router.get("/{run_id}")
async def get_alert_investigation(
    db: DBSession,
    run_id: str = FastAPIPath(...),
    request: Request = None,  # type: ignore[assignment]
) -> dict[str, Any]:
    run = await _get_run_scoped(db, run_id, request)
    return await _hydrated_run_payload(db, run)


@router.get("/{run_id}/document")
async def alert_investigation_document(
    db: DBSession,
    run_id: str = FastAPIPath(...),
    audience: str = Query(default="analyst", pattern="^(board|analyst)$"),
    request: Request = None,  # type: ignore[assignment]
) -> dict[str, Any]:
    """The run as a report document, for one audience.

    The same model `/export/pdf` renders, served as JSON so the preview page
    shows the document that will be exported rather than a second rendering of
    the same run. Two views built from two models is how a preview comes to
    disagree with its own download.
    """
    run = await _get_run_scoped(db, run_id, request)
    payload = await _hydrated_run_payload(db, run)
    return build_report_document(payload, audience=audience)


@router.get("/{run_id}/export/pdf")
async def export_alert_investigation_pdf(
    db: DBSession,
    run_id: str = FastAPIPath(...),
    audience: str = Query(default="analyst", pattern="^(board|analyst)$"),
    download: bool = True,
    request: Request = None,  # type: ignore[assignment]
) -> Response:
    """The run as a PDF: `audience=board` for a one-page brief, `analyst` for
    the full record.

    Rendered from the same document model the `/document` endpoint serves, with
    the same WeasyPrint stack as the per-investigation SOC report, so this
    platform has one PDF pipeline rather than two.
    """
    run = await _get_run_scoped(db, run_id, request)
    payload = await _hydrated_run_payload(db, run)
    document = build_report_document(payload, audience=audience)

    try:
        pdf_bytes = alert_report_render_service.render_pdf(document)
    except ImportError as exc:
        # Said plainly rather than served as a broken download: a zero-byte
        # file the browser calls corrupt is the worst of both.
        raise HTTPException(
            status_code=503,
            detail=f"PDF rendering is unavailable on this deployment: {exc}",
        ) from exc

    disposition = "attachment" if download else "inline"
    filename = alert_report_render_service.filename_for(document)
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f'{disposition}; filename="{filename}"'},
    )


@router.get("/{run_id}/export")
async def export_alert_investigation(
    db: DBSession,
    run_id: str = FastAPIPath(...),
    format: str = Query(default="reports", pattern="^(reports|report|full|envelope|ndjson)$"),
    # Plain defaults, not Query(...): this handler is called directly in tests and
    # a Query object default would be truthy for every flag.
    download: bool = True,
    pretty: bool = True,
    ndjson: bool = False,
    evidence: bool = True,
    request: Request = None,  # type: ignore[assignment]
) -> Response:
    """
    Export the run's JSON reports for consumption by another platform.

    Both list formats have the same shape — a JSON array of self-describing
    documents, each with its own `report_type`:

        format=reports (default)
            [ {ai_assistant}, {indicator}, {indicator}, … ]
            the lean integration contract

        format=report
            [ {executive_summary}, {indicator + soc_report}, … ]
            report-ready: element 0 folds the run metadata and the AI assistant's
            reading of the alert into one executive summary, and every domain/URL
            indicator carries `soc_report` — the exact data model our own SOC PDF
            renders (executive summary, analyst assessment, evidence matrix,
            findings, IOCs, recommended actions, derived intelligence, signals,
            technical evidence sections, methodology). No raw collector dumps:
            this is what another platform needs to rebuild the same document

        format=full
            [ {executive_summary}, {indicator + full investigation}, … ]
            everything: each investigation's complete analyst report plus its raw
            collector evidence (`evidence=false` leaves the evidence out)

        format=envelope
            the run object with `reports` nested inside — for callers that want
            the metadata as an object rather than as the list's first element

    `ndjson=true` (or format=ndjson) serialises the chosen list one document per
    line; `download=false` serves the same bytes inline.
    """
    run = await _get_run_scoped(db, run_id, request)
    payload = await _hydrated_run_payload(db, run)

    shape = "reports" if format == "ndjson" else format
    as_lines = ndjson or format == "ndjson"

    if shape in ("full", "report"):
        investigation_ids = investigation_ids_in(payload)
        outcomes = await load_outcomes(db, investigation_ids) if investigation_ids else {}
        documents = build_documents(payload, outcomes, shape=shape, include_evidence=evidence)
    else:
        documents = payload.get("reports") or []

    if shape == "envelope":
        body = json.dumps(payload, ensure_ascii=False, default=str, indent=2 if pretty else None)
        media_type, extension = "application/json", "json"
    elif as_lines:
        body = "".join(
            json.dumps(document, ensure_ascii=False, default=str) + "\n" for document in documents
        )
        media_type, extension = "application/x-ndjson", "ndjson"
    else:
        body = json.dumps(documents, ensure_ascii=False, default=str, indent=2 if pretty else None)
        media_type, extension = "application/json", "json"

    filename = f"{_export_slug(run)}-{shape}.{extension}"
    disposition = "attachment" if download else "inline"
    return Response(
        content=body,
        media_type=media_type,
        headers={
            "Content-Disposition": f'{disposition}; filename="{filename}"',
            # Lets a poller decide whether the export is final without a second call.
            "X-Alert-Run-Status": str(run.status or ""),
            "X-Alert-Report-Count": str(len(payload.get("reports") or [])),
            "X-Alert-Schema-Version": str(payload.get("schema_version") or ALERT_REPORT_SCHEMA_VERSION),
        },
    )


@router.post("/{run_id}/cancel")
async def cancel_alert_investigation(
    db: DBSession,
    run_id: str = FastAPIPath(...),
    request: Request = None,  # type: ignore[assignment]
) -> dict[str, Any]:
    run = await _get_run_scoped(db, run_id, request)
    if str(run.status or "").lower() not in ACTIVE_STATUSES:
        raise HTTPException(status_code=409, detail="Only queued or running investigations can be cancelled.")

    task_ids: list[str] = []
    known = str((run.result_json or {}).get("task_id") or "").strip()
    if known:
        task_ids.append(known)
    for tid in find_task_ids(task_name="tasks.run_alert_body_investigation", first_arg_value=str(run.id)):
        if tid not in task_ids:
            task_ids.append(tid)
    revoked = revoke_task_ids(task_ids)

    run.status = "cancelled"
    run.completed_at = datetime.now(timezone.utc)
    run.result_json = {
        **(run.result_json or {}),
        "status": "cancelled",
        "error": "Cancelled by user",
    }
    await db.commit()
    return {"run_id": str(run.id), "status": "cancelled", "revoked_task_ids": revoked}


class SandboxSelectionRequest(BaseModel):
    """The indicators an analyst picked out of an alert body for detonation."""

    investigation_ids: list[str] = Field(..., min_length=1, max_length=25)


@router.post("/{run_id}/sandbox")
async def sandbox_selected_indicators(
    body: SandboxSelectionRequest,
    db: DBSession,
    run_id: str = FastAPIPath(...),
    request: Request = None,  # type: ignore[assignment]
) -> dict[str, Any]:
    """Detonate the selected indicators from this run in ANY.RUN.

    The sandbox is deliberately absent from the automatic alert-body path — one
    pasted alert can carry dozens of URLs, and each detonation costs a licence
    request against a monthly allowance and holds the single analysis slot for
    around two minutes. This is where the analyst spends that budget on the
    handful worth it.
    """
    from app.collectors.registry import get_collector
    from app.tasks.sandbox_task import run_sandbox_batch

    run = await _get_run_scoped(db, run_id, request)
    payload = _run_payload(run)

    # Only indicators this run actually produced. Without this the endpoint
    # would detonate any investigation id a caller cared to name.
    allowed: dict[str, str] = {}
    for report in payload.get("indicator_reports") or []:
        if not isinstance(report, dict):
            continue
        for key in ("investigation", "prior_investigation"):
            ref = report.get(key)
            if isinstance(ref, dict):
                ref_id = str(ref.get("investigation_id") or "").strip()
                if ref_id:
                    allowed[ref_id] = str((report.get("indicator") or {}).get("value") or "")

    requested = [str(i).strip() for i in body.investigation_ids if str(i).strip()]
    unknown = [i for i in requested if i not in allowed]
    if unknown:
        raise HTTPException(
            status_code=400,
            detail=f"{len(unknown)} indicator(s) do not belong to this run.",
        )

    collector_cls = get_collector("hybrid_analysis")
    supported = set(getattr(collector_cls, "supported_types", ()) or ())

    accepted: list[dict[str, Any]] = []
    rejected: list[dict[str, Any]] = []
    seen: set[str] = set()

    for investigation_id in requested:
        if investigation_id in seen:
            continue
        seen.add(investigation_id)
        try:
            parsed = uuid.UUID(investigation_id)
        except ValueError:
            rejected.append({"investigation_id": investigation_id, "reason": "invalid_id"})
            continue

        result = await db.execute(select(Investigation).where(Investigation.id == parsed))
        inv = result.scalars().first()
        if inv is None:
            rejected.append({"investigation_id": investigation_id, "reason": "not_found"})
            continue

        state = str(inv.state or "").lower()
        if state not in {"concluded", "failed"}:
            # Re-running a collector under a live pipeline races the pipeline's
            # own evidence write, and the loser is whichever finishes second.
            rejected.append({"investigation_id": investigation_id, "reason": f"still_{state}"})
            continue

        observable_type = str(inv.observable_type or "domain").strip()
        if observable_type not in supported:
            rejected.append({"investigation_id": investigation_id, "reason": f"unsupported_type:{observable_type}"})
            continue

        accepted.append({"investigation_id": investigation_id, "indicator": allowed.get(investigation_id, inv.domain)})

    if not accepted:
        raise HTTPException(
            status_code=409,
            detail="None of the selected indicators can be sandboxed right now.",
        )

    task = run_sandbox_batch.delay([a["investigation_id"] for a in accepted], run_id=str(run.id))

    return {
        "run_id": str(run.id),
        "task_id": getattr(task, "id", None),
        "queued": accepted,
        "rejected": rejected,
        # One at a time, ~111s each measured across stored runs. The estimate is
        # what stops the page looking hung on a selection of six.
        "estimated_seconds": len(accepted) * 111,
    }


@router.delete("/{run_id}")
async def delete_alert_investigation(
    db: DBSession,
    run_id: str = FastAPIPath(...),
    request: Request = None,  # type: ignore[assignment]
) -> dict[str, Any]:
    """
    Delete an alert-body run and the investigations it started.

    Only investigations this run *spawned* are removed. One it merely reused
    existed before the alert and stays, as does any investigation another alert
    run still references — deleting those would leave that run's reports pointing
    at nothing.
    """
    run = await _get_run_scoped(db, run_id, request)
    payload = _run_payload(run)

    spawned = _spawned_investigation_ids(payload)
    shared = await _investigations_referenced_by_other_runs(db, spawned, exclude_run_id=str(run.id))
    deletable = [i for i in spawned if i not in shared]

    deleted: list[str] = []
    for investigation_id in deletable:
        if await _delete_investigation(db, investigation_id):
            deleted.append(investigation_id)

    await db.delete(run)
    await db.commit()
    logger.info(
        "Deleted alert run %s with %d spawned investigation(s), %d kept (shared)",
        run_id,
        len(deleted),
        len(shared),
    )
    return {
        "run_id": str(run.id),
        "deleted": True,
        "deleted_investigations": deleted,
        "kept_investigations": sorted(shared),
    }


# ── Helpers ───────────────────────────────────────────────────────────────────


async def _wait_for_report(
    db: DBSession,
    queued: dict[str, Any],
    *,
    timeout: int,
    request: Request | None = None,
) -> Any:
    """
    Hold the request until the run finishes, then return its report list.

    The list is exactly what `/export?format=report` serves, so a synchronous
    sender and a polling one consume the same documents. If the run outlasts the
    caller's patience the queued response comes back with 202 instead — the work
    continues, and `links.report` still leads to it.

    A deduplicated delivery waits on (and returns) the run it matched. Usually
    that run is already finished, so the report comes back immediately; if the
    first delivery is still being investigated, the second waits for the same
    answer rather than starting a second copy of the work.
    """
    run_id = str(queued.get("run_id") or "")
    budget = max(MIN_WAIT_TIMEOUT_SECONDS, min(MAX_WAIT_TIMEOUT_SECONDS, int(timeout)))
    deadline = time.monotonic() + budget

    while True:
        db.expire_all()  # the run is written by the worker, not by this session
        run = await _get_run_scoped(db, run_id, request)
        if str(run.status or "").lower() not in ACTIVE_STATUSES:
            break
        if time.monotonic() >= deadline:
            logger.info("Synchronous alert ingest timed out after %ss for run %s", budget, run_id)
            duplicate_note = (
                "This alert was already being investigated when you re-sent it. "
                if queued.get("deduplicated")
                else ""
            )
            return JSONResponse(
                status_code=202,
                content={
                    **queued,
                    "status": run.status,
                    "message": (
                        f"{duplicate_note}Still running after {budget}s — the investigation "
                        f"continues. Fetch links.report when it finishes, or pass a larger "
                        f"wait_timeout."
                    ),
                },
                headers=_ingest_headers(queued),
            )
        await asyncio.sleep(WAIT_POLL_SECONDS)

    payload = await _hydrated_run_payload(db, run)
    investigation_ids = investigation_ids_in(payload)
    outcomes = await load_outcomes(db, investigation_ids) if investigation_ids else {}
    documents = build_documents(payload, outcomes, shape="report")

    # A duplicate gets the report the first delivery produced — that is what the
    # sender asked for by waiting. The fact that it is a re-delivery travels on
    # the executive summary and in the headers, so it is still visible without
    # changing the shape of the list.
    if queued.get("deduplicated") and documents:
        matched = (
            f"alert id {queued.get('external_ref')}"
            if queued.get("deduplicated_by") == "external_ref" and queued.get("external_ref")
            else "an identical alert body"
        )
        documents[0] = {
            **documents[0],
            "ingest": {
                "deduplicated": True,
                "deduplicated_by": queued.get("deduplicated_by"),
                "run_id": run_id,
                "external_ref": queued.get("external_ref"),
                "message": (
                    f"Duplicate delivery — {matched} was already investigated as run "
                    f"{run_id}. Nothing was re-investigated; this is that run's report."
                ),
            },
        }
    return JSONResponse(content=jsonable_encoder(documents), headers=_ingest_headers(queued))


def _ingest_headers(queued: dict[str, Any]) -> dict[str, str]:
    """
    Ingest metadata a sender can read without parsing the body.

    The synchronous response body is the report list itself, so there is no
    envelope to put this in — a SOAR that only wants to know "did you actually
    run anything?" reads the header and skips the JSON.
    """
    headers = {
        "X-Alert-Run-Id": str(queued.get("run_id") or ""),
        "X-Alert-Deduplicated": "true" if queued.get("deduplicated") else "false",
    }
    if queued.get("deduplicated_by"):
        headers["X-Alert-Deduplicated-By"] = str(queued["deduplicated_by"])
    return headers


def _spawned_investigation_ids(payload: dict[str, Any]) -> list[str]:
    """Investigations this run created — reused ones are recorded elsewhere."""
    ids: list[str] = []
    for report in payload.get("indicator_reports") or []:
        if not isinstance(report, dict):
            continue
        investigation = report.get("investigation")
        if not isinstance(investigation, dict):
            continue
        investigation_id = str(investigation.get("investigation_id") or "").strip()
        if investigation_id and investigation_id not in ids:
            ids.append(investigation_id)
    return ids


async def _investigations_referenced_by_other_runs(
    db: DBSession,
    investigation_ids: list[str],
    *,
    exclude_run_id: str,
) -> set[str]:
    """
    Of these investigations, the ones another alert run also points at.

    A run that reused an investigation renders its report from that record, so
    deleting it would gut the other run's export. The stored payload is JSONB with
    the id nested several levels down; a text match is exact enough here (ids are
    UUIDs) and the table holds one row per alert.
    """
    if not investigation_ids:
        return set()
    try:
        rows = (
            await db.execute(
                select(AlertBodyInvestigationRun.id, AlertBodyInvestigationRun.result_json).where(
                    AlertBodyInvestigationRun.id != uuid.UUID(exclude_run_id)
                )
            )
        ).all()
    except Exception as exc:
        # Better to keep an investigation than to delete one another run needs.
        logger.warning("Could not check shared investigations: %s — keeping all", exc)
        return set(investigation_ids)

    shared: set[str] = set()
    for _row_id, result_json in rows:
        blob = json.dumps(result_json or {}, default=str)
        for investigation_id in investigation_ids:
            if investigation_id in blob:
                shared.add(investigation_id)
    return shared


async def _delete_investigation(db: DBSession, investigation_id: str) -> bool:
    """Revoke any running task for the investigation, then delete it."""
    try:
        parsed_id = uuid.UUID(investigation_id)
    except ValueError:
        return False

    investigation = await db.get(Investigation, parsed_id)
    if investigation is None:
        return False

    task_ids: list[str] = []
    try:
        client = redis_lib.Redis.from_url(get_settings().redis_url)
        tracked = client.get(f"investigation-task:{investigation_id}")
        if tracked:
            task_ids.append(tracked.decode("utf-8", errors="ignore"))
        client.delete(f"investigation-task:{investigation_id}")
    except Exception:
        pass
    for tid in find_task_ids(
        task_name="tasks.run_investigation",
        kwarg_key="investigation_id",
        kwarg_value=investigation_id,
    ):
        if tid not in task_ids:
            task_ids.append(tid)
    if task_ids:
        revoke_task_ids(task_ids)

    await db.delete(investigation)
    return True


def _ingest_response(
    run: AlertBodyInvestigationRun,
    *,
    deduplicated: bool,
    deduplicated_by: str | None = None,
    indicators: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """
    What the sending platform gets back: the run, and every way to fetch it.

    `links` are ready to use — a caller that only stores `links.report` needs to
    know nothing else about our API. On a duplicate the same shape comes back for
    the run we already have, with `deduplicated_by` saying what matched.
    """
    run_id = str(run.id)
    base = f"/api/alert-investigations/{run_id}"
    payload = run.result_json or {}
    extraction = payload.get("extraction") or {}
    callback = payload.get("callback") or {}
    external_ref = payload.get("external_ref")
    return {
        "run_id": run_id,
        "status": run.status,
        "title": run.title,
        "deduplicated": deduplicated,
        "deduplicated_by": deduplicated_by if deduplicated else None,
        "external_ref": external_ref,
        "indicators": indicators if indicators is not None else (payload.get("indicators") or []),
        "indicator_count": run.indicator_count,
        "investigable_count": extraction.get("investigable_total"),
        "excluded_count": extraction.get("excluded_total") or 0,
        "links": {
            "run": base,
            "report": f"{base}/export?format=report",
            "reports": f"{base}/export?format=reports",
            "full": f"{base}/export?format=full",
            "cancel": f"{base}/cancel",
            "ui": f"/alert-investigations/{run_id}",
        },
        "callback": (
            {"url": run.callback_url, "status": callback.get("status") or "pending"}
            if run.callback_url
            else None
        ),
        "message": _ingest_message(
            run_id,
            deduplicated=deduplicated,
            deduplicated_by=deduplicated_by,
            external_ref=external_ref,
            status=run.status,
            investigable=extraction.get("investigable_total", 0),
            excluded=extraction.get("excluded_total") or 0,
        ),
    }


def _ingest_message(
    run_id: str,
    *,
    deduplicated: bool,
    deduplicated_by: str | None,
    external_ref: str | None,
    status: str | None,
    investigable: Any,
    excluded: int = 0,
) -> str:
    """One sentence the sending platform can log or show as-is."""
    if not deduplicated:
        skipped = f" {excluded} indicator(s) skipped by the exclusion list." if excluded else ""
        return f"Alert investigation queued for {investigable} indicator(s).{skipped}"
    state = "still running" if str(status or "").lower() in ACTIVE_STATUSES else "already investigated"
    if deduplicated_by == "external_ref" and external_ref:
        return (
            f"Duplicate alert: id {external_ref} was {state} as run {run_id} — "
            f"nothing new was queued. Fetch links.report for its result."
        )
    return f"Identical alert body already investigated — returning run {run_id}."


def _validated_alert_body(value: str) -> str:
    alert_body = str(value or "").strip()
    if not alert_body:
        raise HTTPException(status_code=400, detail="Alert body cannot be empty.")
    # **No size rejection, decided again on 2026-10-21 rather than inherited.**
    # A large alert is still an alert, and a sender that gets 413 is left
    # holding an event nothing will ever look at — the platform has no record
    # of it and no way to say what it contained. That reasoning still holds.
    #
    # What changed is that "size is handled where it costs something" is now
    # true of the expensive place as well. Three limits, each where it bites:
    #   * the analysis window below, which truncates and says so;
    #   * the list query, which no longer reads this column;
    #   * `alert_ai_max_prompt_tokens` — the analysis refuses to send a prompt
    #     over the model's context and records `withheld`, instead of spending
    #     1,792 seconds sanitising a body the provider then rejects. That
    #     happened once, on 2026-08-31.
    # So the absence of a limit here is a choice about the ingest contract,
    # not an absence of limits.
    return alert_body


def _with_row_metadata(
    payload: dict[str, Any], run: AlertBodyInvestigationRun
) -> dict[str, Any]:
    """Fold the row's own columns into a payload built from `result_json`.

    One implementation, called from both `_run_payload` and the hydrating path,
    which re-applied it after persisting: two copies of this drift, and the
    second one is the stale one.

    The alert's identity columns are included under their own names, which
    collide with nothing in `result_json` — no completed run carries an
    `entity_host` or `detection_name` key. The report document falls back to
    them when the nested `entity`/`alert_fields` copy was never written, which
    is 2,493 of 29,387 completed runs for the host alone; see
    `alert_report_document_service.alert_identity`. `event_time` is the one
    name that does collide, so the stored value keeps precedence and the
    column only fills a gap.
    """
    payload.update(_list_item(run))
    payload["alert_body"] = run.alert_body
    payload["context"] = run.context
    payload["entity_host"] = run.entity_host
    payload["entity_user"] = run.entity_user
    payload["detection_name"] = run.detection_name
    payload["detection_rule_name"] = run.detection_rule_name
    payload["event_time"] = payload.get("event_time") or (
        run.event_time.isoformat() if run.event_time else None
    )
    return payload


def _run_payload(run: AlertBodyInvestigationRun) -> dict[str, Any]:
    """The run as the API serves it — result JSON plus the row's own metadata."""
    payload = dict(run.result_json or {})
    reports = payload.get("indicator_reports") or []
    if reports and not payload.get("summary"):
        payload["summary"] = summarize_indicator_reports(reports)
    if reports and not payload.get("reports"):
        ai_report = payload.get("ai_report")
        payload["reports"] = ([ai_report] if ai_report else []) + reports
    _with_row_metadata(payload, run)
    # One implementation of "what the sources found", shared by the run view, the
    # report preview and the export.
    payload["indicator_summary"] = build_indicator_summary(reports)
    return payload


async def _hydrated_run_payload(db: DBSession, run: AlertBodyInvestigationRun) -> dict[str, Any]:
    """
    The run payload, with any report still waiting on a spawned investigation
    refreshed from that investigation's current state.

    A domain investigation can outlive the alert run that started it. Rather than
    serving a stale "investigating" placeholder for ever, every read folds the
    finished verdict back into the run — and persists it, so the next export is
    already complete.
    """
    payload = _run_payload(run)
    reports = payload.get("indicator_reports") or []
    pending = pending_investigation_ids(reports)
    if not pending:
        return payload

    outcomes = await load_outcomes(db, pending)
    if not hydrate_pending_reports(reports, outcomes, schema_version=ALERT_REPORT_SCHEMA_VERSION):
        return payload

    summary = summarize_indicator_reports(reports)
    payload["summary"] = {**(payload.get("summary") or {}), **summary}
    ai_report = payload.get("ai_report")
    payload["indicator_reports"] = reports
    payload["reports"] = ([ai_report] if ai_report else []) + reports

    try:
        stored = dict(run.result_json or {})
        stored["indicator_reports"] = reports
        stored["reports"] = payload["reports"]
        stored["summary"] = payload["summary"]
        run.result_json = stored
        run.overall_verdict = summary.get("overall_verdict") or run.overall_verdict
        run.indicator_risk_score = summary.get("highest_risk_score") or run.indicator_risk_score
        await db.commit()
    except Exception as exc:  # a failed write must not break the read
        logger.warning("Could not persist hydrated alert run %s: %s", run.id, exc)
        await db.rollback()

    return _with_row_metadata(payload, run)


def _export_slug(run: AlertBodyInvestigationRun) -> str:
    """Filename stem: readable title, then the run id so exports stay unique."""
    title = re.sub(r"[^a-z0-9]+", "-", str(run.title or "").lower()).strip("-")
    stem = f"alert-{title[:48]}" if title else "alert"
    return f"{stem}-{run.id}"


async def _attach_prior_investigations(db: DBSession, indicators: list[dict[str, Any]]) -> None:
    """
    Tag each extracted indicator with the platform's most recent investigation of
    that exact value, so the analyst sees what is already known before starting —
    and so the run can reuse it instead of re-collecting.
    """
    if not indicators:
        return
    settings = get_settings()
    history = await find_prior_investigations(db, pairs_from_indicators(indicators))
    annotate_indicators(
        indicators,
        history,
        max_age_days=int(settings.alert_prior_investigation_max_age_days),
    )


async def _apply_exclusions(
    db: DBSession, extraction: dict[str, Any], *, matcher: Any | None = None
) -> int:
    """
    Mark whitelisted indicators as not-to-be-investigated, and re-count.

    Doing this before the run is created is the whole point: an excluded value
    never reaches a collector, so the quota is saved rather than refunded.
    `investigable_total` is what the pipeline reads, so it has to reflect the
    exclusions too.
    """
    indicators = extraction.get("indicators") or []
    if not indicators:
        return 0
    if matcher is None:
        matcher = await load_matcher(db)
    excluded = apply_to_indicators(indicators, matcher)
    if excluded:
        extraction["investigable_total"] = sum(1 for item in indicators if item.get("investigable"))
    return excluded


def rule_from_pasted_body(alert_body: str) -> dict[str, str | None]:
    """Recover the rule from a body that is a raw SIEM document.

    An alert pasted straight out of Wazuh or OpenSearch is nested JSON: the rule
    lives at `rule.id` and `rule.description`, not in the flat `Rule:` header the
    field extractor reads. The machine-to-machine ingest endpoint has always
    normalised that; the paste path did not, so a native Wazuh alert was stored
    with no rule at all.

    That is not a cosmetic gap. Correlation requires two *distinct* detection
    rules on an entity, and an empty rule id is discarded before the count — so
    a whole chain of pasted Wazuh alerts on one host could never form a case
    however well it scored on every other axis. Eight alerts of a simulated
    intrusion on EXP-FIN-034 sat in the database with correct hosts, correct
    event times and correct verdicts, and correlated with nothing.
    """
    text = (alert_body or "").strip()
    if not text.startswith("{"):
        return {}
    try:
        payload = json.loads(text)
    except (ValueError, TypeError):
        return {}
    if not isinstance(payload, dict) or not looks_like_siem_alert(payload):
        return {}
    normalized = normalize_alert_payload(payload)
    # Either a rule or nothing. looks_like_siem_alert is deliberately permissive
    # — it admits any JSON object with event-ish keys — so returning a dict of
    # Nones would make "this document had no rule" indistinguishable from "this
    # document was not an alert" at the call site.
    recovered_id = (normalized.get("detection_rule_id") or "").strip()
    if not recovered_id:
        return {}
    return {
        "detection_rule_id": recovered_id,
        "detection_rule_name": (normalized.get("detection_rule_name") or "").strip() or None,
    }


def _run_title(title: str | None, alert_body: str) -> str:
    explicit = (title or "").strip()
    if explicit:
        return explicit[:255]
    first_line = next((line.strip() for line in alert_body.splitlines() if line.strip()), "")
    return (first_line or "Alert body")[:255]


async def _get_run_scoped(
    db: DBSession, run_id: str, request: Request | None
) -> AlertBodyInvestigationRun:
    """`_get_run`, refused when the caller's tenant scope does not cover it.

    The single enforcement point for every per-run route. A route added later
    that loads a run through this is scoped by construction; one that reaches
    past it is caught by `test_every_run_route_is_tenant_scoped`.

    404, not 403 — a 403 confirms the run exists, which is exactly the fact a
    client-restricted caller is not entitled to.
    """
    run = await _get_run(db, run_id)
    # getattr: a stubbed or legacy run object without the column is treated as
    # unassigned, which only an all-tenants caller can read.
    tenant_scope.assert_can_read(_scope(request), getattr(run, "tenant_id", None))
    return run


async def _get_run(db: DBSession, run_id: str) -> AlertBodyInvestigationRun:
    try:
        parsed_id = uuid.UUID(run_id)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail="Invalid run id format.") from exc
    run = (
        (await db.execute(select(AlertBodyInvestigationRun).where(AlertBodyInvestigationRun.id == parsed_id)))
        .scalars()
        .first()
    )
    if not run:
        raise HTTPException(status_code=404, detail="Alert investigation run not found.")
    return run


def _list_item(row: AlertBodyInvestigationRun) -> dict[str, Any]:
    return {
        "run_id": str(row.id),
        "id": str(row.id),
        "title": row.title,
        "status": row.status,
        "indicator_count": row.indicator_count,
        "overall_verdict": row.overall_verdict,
        "highest_risk_score": row.indicator_risk_score,
        "created_at": row.created_at.isoformat() if row.created_at else None,
        "completed_at": row.completed_at.isoformat() if row.completed_at else None,
        "error": (row.result_json or {}).get("error"),
        # Deleting this run deletes these too — the list needs it for the confirm.
        "spawned_investigation_count": len(_spawned_investigation_ids(row.result_json or {})),
    }
