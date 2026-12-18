"""
Admin and operational health endpoints.
"""

from __future__ import annotations

import asyncio
import os
from typing import Any

from datetime import datetime, timezone

from fastapi import APIRouter, Body, HTTPException, Request

from app.config import get_settings
from app.dependencies import DBSession
from app.models.schemas import APIHealthResponse
from app.services.api_health_service import get_api_health_snapshot

router = APIRouter(prefix="/api/admin", tags=["admin"])


@router.get("/api-health", response_model=APIHealthResponse)
async def get_api_health() -> APIHealthResponse:
    # On a cold cache this probes three providers with blocking HTTP calls, up
    # to 10s each. Inline on the event loop that is 30 seconds during which the
    # API answers nothing at all — which is what made this page return
    # "Internal Server Error" on first load and succeed on a refresh.
    return await asyncio.to_thread(get_api_health_snapshot)


@router.get("/opensearch-health")
async def get_opensearch_health() -> dict:
    """Does the log cluster answer with the configuration we actually ship?

    This exists because a probe run with `OPENSEARCH_VERIFY_TLS=false` proves
    the query works and proves nothing about the deployed setting. This one
    reads the live settings — CA bundle included — and either connects or says
    exactly why not, so "the CA is installed correctly" is a thing that can be
    checked rather than assumed.

    Safe to call at any time: it is a GET against `/` on the cluster.
    """
    from starlette.concurrency import run_in_threadpool

    from app.services import opensearch_client as osc

    settings = get_settings()

    def _probe() -> dict:
        bundle = str(getattr(settings, "opensearch_ca_bundle", "") or "")
        base = {
            "verify_tls": bool(settings.opensearch_verify_tls),
            "ca_bundle": bundle or None,
            "ca_bundle_present": bool(bundle) and os.path.exists(bundle),
            "nodes_configured": sum(
                1 for i in (1, 2, 3) if getattr(settings, f"opensearch_node{i}", "")
            ),
            "index_pattern": settings.opensearch_index_pattern,
        }
        if not settings.opensearch_verify_tls:
            base["warning"] = (
                "Certificate verification is disabled. The cluster's admin password is "
                "being sent over a connection nobody has checked."
            )
        try:
            with osc.OpenSearchClient(settings=settings) as client:
                base.update({"reachable": True, **client.ping()})
        except Exception as exc:  # noqa: BLE001
            base.update({"reachable": False, "error": osc.redact(exc)[:300]})
        return base

    return await run_in_threadpool(_probe)


# --- which model answers which job ------------------------------------------


def _ai_identity(request: Request | None) -> dict | None:
    """The authenticated caller, as the auth middleware left it."""
    state = getattr(request, "state", None) if request is not None else None
    return getattr(state, "identity", None) if state is not None else None


@router.get("/ai-models")
async def get_ai_model_assignments(
    db: DBSession,
    refresh: bool = False,
) -> dict:
    """Every job that calls a model, what answers it now, and where that came from.

    The three fields a reader needs and the UI cannot compute for itself:
    `source` (a stored choice, the env default, or the built-in literal),
    `reason` (why a stored choice was not honoured — a selected vendor whose
    API key has since been removed is not the same state as no choice), and
    `priced` (whether this deployment can cost the model at all).

    `priced` is here because choosing a model silently changes what the cost
    page can tell you. Anthropic ids are priced from a built-in table; anything
    else needs a rate in AI_MODEL_PRICES, and without one the call is metered
    as an `unpriced_call` and contributes no money to any total. A guessed rate
    would be worse, so the honest move is to say the number will be missing.
    """
    from app.services import ai_model_registry as registry
    from app.services.ai_cost_service import price_for

    settings = get_settings()
    assignments = await registry.assignments_async(db)
    available = registry.configured_vendor_keys(settings)

    purposes = []
    for purpose in registry.PURPOSES:
        resolved = registry.resolve(
            purpose.key, assignments=assignments, settings=settings
        )
        stored = assignments.get(purpose.key) or {}
        purposes.append({
            "key": purpose.key,
            "label": purpose.label,
            "description": purpose.description,
            "call_site": purpose.call_site,
            # What is stored, which may be nothing. Kept separate from the
            # resolution so the form shows the choice and the consequence.
            "assigned_vendor": stored.get("vendor"),
            "assigned_model": stored.get("model"),
            "effective": resolved.as_json(),
            "priced": price_for(resolved.model) is not None,
            # Which vendors this job can actually run on. The UI offers only
            # these, so a choice that the code would ignore cannot be made.
            "vendors": list(purpose.supported_vendors or [v.key for v in registry.VENDORS]),
        })

    # The models each provider will accept, asked of the provider. Fetched in
    # a thread: these are blocking HTTP calls and this is the event loop —
    # inline they made the API health page return "Internal Server Error" on
    # first load and succeed on a refresh. Cached for ten minutes, because the
    # listing changes on the vendor's release cadence and this runs on every
    # Settings render.
    from app.services import ai_model_catalogue

    catalogue: dict[str, tuple[list[dict[str, Any]], str | None]] = {}
    for vendor in registry.VENDORS:
        catalogue[vendor.key] = await asyncio.to_thread(
            ai_model_catalogue.for_vendor, vendor.key, settings, refresh=refresh
        )

    return {
        "vendors": [
            {
                "key": v.key,
                "label": v.label,
                "configured": v.key in available,
                # The deployment-wide model for this vendor: what a job gets
                # when it names the vendor but pins no model.
                "default_model": registry.default_for(v.key, settings)[0],
                "key_env": v.key_field.upper(),
                "model_env": v.model_field.upper(),
                # Always carries whatever is actually in use, even if the
                # vendor no longer lists it — otherwise the dropdown would
                # silently drop the current value and the first save would
                # change the model by accident.
                "models": ai_model_catalogue.with_current(
                    catalogue[v.key][0],
                    registry.default_for(v.key, settings)[0],
                    *[
                        (assignments.get(p.key) or {}).get("model")
                        for p in registry.PURPOSES
                        if (assignments.get(p.key) or {}).get("vendor") == v.key
                    ],
                ),
                # Set only when the list could not be fetched. The UI shows it
                # and falls back to a text field, so a provider outage never
                # makes a model unchangeable.
                "models_reason": catalogue[v.key][1],
            }
            for v in registry.VENDORS
        ],
        "purposes": purposes,
        # No vendor configured at all is worth stating once, loudly: every job
        # below is then describing a call that cannot succeed.
        "any_vendor_configured": bool(available),
    }


@router.put("/ai-models/{purpose}")
async def set_ai_model_assignment(
    purpose: str,
    db: DBSession,
    body: dict = Body(default_factory=dict),
    request: Request = None,  # type: ignore[assignment]
) -> dict:
    """Choose the vendor, and optionally the model, for one job.

    `model` may be omitted or blank, which means "this vendor's configured
    model" — a real instruction, kept distinct from pinning an id so a later
    change to OPENAI_MODEL still reaches the jobs nobody pinned.

    An analyst action, like re-analysis: it changes what every future report
    on this deployment is written by, so it needs a signed-in account and is
    recorded with the username.
    """
    from app.services import ai_model_registry as registry

    identity = _ai_identity(request)
    if not identity or identity.get("kind") != "user":
        raise HTTPException(
            403, "Changing a model assignment needs a signed-in account."
        )

    if purpose not in registry.PURPOSES_BY_KEY:
        raise HTTPException(404, f"No job called {purpose!r} calls a model.")

    vendor = str(body.get("vendor") or "").strip()
    if vendor not in registry.VENDORS_BY_KEY:
        raise HTTPException(
            400,
            f"{vendor!r} is not a provider this build can call. "
            f"Known: {', '.join(registry.VENDORS_BY_KEY)}.",
        )

    # A job that cannot run on this vendor refuses the choice rather than
    # storing it: a stored assignment the code ignores is worse than no
    # assignment, because Settings then shows a model that is not being used.
    supported = registry.PURPOSES_BY_KEY[purpose].supported_vendors
    if supported and vendor not in supported:
        raise HTTPException(
            400,
            f"{registry.PURPOSES_BY_KEY[purpose].label} cannot run on "
            f"{registry.VENDORS_BY_KEY[vendor].label}: "
            f"{registry.PURPOSES_BY_KEY[purpose].description}",
        )

    model = str(body.get("model") or "").strip() or None
    if model and len(model) > 128:
        raise HTTPException(400, "That model id is longer than the column allows.")
    # Refused rather than silently re-routed: `_call_with_fallback` dispatches
    # on the id's prefix, so storing a claude- id under OpenAI would produce a
    # row whose vendor column and actual behaviour disagree.
    if model and registry.vendor_of_model(model) != vendor:
        raise HTTPException(
            400,
            f"{model!r} looks like a "
            f"{registry.VENDORS_BY_KEY[registry.vendor_of_model(model) or 'openai'].label} "
            f"model, but it is being assigned to "
            f"{registry.VENDORS_BY_KEY[vendor].label}. The provider is chosen "
            "from the model id when a call is made, so these have to agree.",
        )

    from sqlalchemy import select

    from app.models.database import AIModelAssignment

    row = (
        await db.execute(
            select(AIModelAssignment).where(AIModelAssignment.purpose == purpose)
        )
    ).scalar_one_or_none()
    username = str(identity.get("username") or "unknown")
    if row is None:
        row = AIModelAssignment(
            purpose=purpose, vendor=vendor, model=model, updated_by=username
        )
        db.add(row)
    else:
        row.vendor = vendor
        row.model = model
        row.updated_by = username
        row.updated_at = datetime.now(timezone.utc)
    await db.commit()

    settings = get_settings()
    resolved = registry.resolve(
        purpose,
        assignments={purpose: {"vendor": vendor, "model": model}},
        settings=settings,
    )
    return {
        "purpose": purpose,
        "assigned_vendor": vendor,
        "assigned_model": model,
        "effective": resolved.as_json(),
        "updated_by": username,
    }


@router.delete("/ai-models/{purpose}")
async def clear_ai_model_assignment(
    purpose: str,
    db: DBSession,
    request: Request = None,  # type: ignore[assignment]
) -> dict:
    """Put one job back on the deployment default.

    Deleting the row rather than writing the current default into it: those are
    different states. A job with no row follows OPENAI_MODEL wherever it goes;
    a job pinned to today's value of OPENAI_MODEL does not, and would quietly
    stop tracking a later change to it.
    """
    from app.services import ai_model_registry as registry

    identity = _ai_identity(request)
    if not identity or identity.get("kind") != "user":
        raise HTTPException(
            403, "Changing a model assignment needs a signed-in account."
        )
    if purpose not in registry.PURPOSES_BY_KEY:
        raise HTTPException(404, f"No job called {purpose!r} calls a model.")

    from sqlalchemy import delete

    from app.models.database import AIModelAssignment

    await db.execute(
        delete(AIModelAssignment).where(AIModelAssignment.purpose == purpose)
    )
    await db.commit()
    resolved = registry.resolve(purpose, assignments={}, settings=get_settings())
    return {"purpose": purpose, "cleared": True, "effective": resolved.as_json()}
