"""Which model answers which job, and where that answer came from.

The platform makes model calls from six modules, and every one of them resolved
its model the same way: `settings.openai_model` for the primary,
`settings.anthropic_model` for the fallback, each with its own hardcoded
literal as a last resort. Two env vars for the whole deployment. So "use the
cheap model for alert triage and the good one for case stories" could not be
expressed at all, and changing either model meant an edit to `.env` and a
restart of the api, the worker and beat.

This module is the single place that answers "what model runs this job". It
holds three things: the vendors (derived from which API keys are actually set),
the jobs (`PURPOSES`, each tied to a real call site), and `resolve()`.

What it deliberately does not do
-------------------------------
**No `enabled` flag, and no cache.** Following `TenantIntegration`: a resolution
is *derived* on each call from the stored row plus the settings, so a vendor
whose key was removed stops being chosen without anybody remembering to
un-tick it. The read is a single indexed row against Postgres and the call it
precedes takes seconds against a model API, so a cache would buy nothing and
would mean a choice made in Settings did not take effect until something
expired.

**It never silently substitutes.** Every `Resolution` carries `source` and,
when an assignment was not honoured, `reason`. An assignment naming a vendor
whose key has since been removed is a different state from no assignment at
all, and both differ from "assigned exactly the default" — the UI and the logs
can tell all three apart.

**It does not remove the fallback.** Pinning a job to a vendor chooses which
one is tried *first*. The other configured vendor still catches an outage,
because turning a provider incident into a dead feature is a worse failure than
running a job on the second-choice model for an hour.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import Any, Mapping

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class Vendor:
    """One model provider, and how to tell whether it is usable."""

    key: str
    label: str
    #: The Settings field holding the credential. Presence of a non-empty value
    #: is the whole of "configured" — there is no separate boolean to disagree
    #: with it.
    key_field: str
    #: The Settings field holding this vendor's deployment-wide model, i.e. the
    #: value a purpose falls back to when nothing is assigned to it.
    model_field: str
    #: Used only when the env var is blank too. Kept because every call site
    #: already carried its own copy of exactly these strings.
    builtin_model: str
    #: How a model id for this vendor is recognised in a bare string. The
    #: existing router dispatches on `model.startswith("claude-")`, so this
    #: records that rule rather than inventing a second one.
    id_prefix: str | None = None


VENDORS: tuple[Vendor, ...] = (
    Vendor(
        key="openai",
        label="OpenAI",
        key_field="openai_api_key",
        model_field="openai_model",
        builtin_model="gpt-5.6-luna",
    ),
    Vendor(
        key="anthropic",
        label="Anthropic",
        key_field="anthropic_api_key",
        model_field="anthropic_model",
        builtin_model="claude-haiku-4-5-20251001",
        id_prefix="claude-",
    ),
)

VENDORS_BY_KEY: dict[str, Vendor] = {v.key: v for v in VENDORS}


@dataclass(frozen=True)
class Purpose:
    """One job that calls a model.

    `call_site` is not decoration: it is the thing that makes this list
    checkable. A purpose with no call site is a dropdown entry that changes
    nothing, which is the failure mode this platform has hit nine times with
    hand-maintained lists — so a test asserts every purpose names a module that
    exists and consults this registry.
    """

    key: str
    label: str
    description: str
    #: Module that performs the call, as an import path.
    call_site: str
    #: Vendors this job can actually run on, when that is narrower than the
    #: vendors the deployment has configured. None means "any configured one".
    #:
    #: Not a style preference: the screenshot job sends images and parses a
    #: schema through the OpenAI Responses API, and there is no Anthropic path
    #: in that module at all. Offering Anthropic for it would be a dropdown
    #: entry that changes nothing — or worse, one that breaks the job — which
    #: is the exact failure this codebase has hit ten times with hand-kept
    #: lists. The API refuses an unsupported vendor rather than storing it.
    supported_vendors: tuple[str, ...] | None = None


#: Every job, in the order they are shown. Derived by reading the six modules
#: that construct a model client, not from a guess about what the product does.
PURPOSES: tuple[Purpose, ...] = (
    Purpose(
        key="indicator_investigation",
        label="Domain & indicator investigations",
        description=(
            "The investigation report for one domain, IP, URL or hash — the "
            "analyst loop that reads the collected evidence and may ask for "
            "more. The most expensive job here: it can run several iterations "
            "for a single indicator."
        ),
        call_site="app.analyst.orchestrator",
    ),
    Purpose(
        key="alert_analysis_auto",
        label="Automatic alert investigation",
        description=(
            "Alerts arriving from another platform over an API key. This is "
            "the high-volume job — one call per ingested alert, including the "
            "overwhelming majority that turn out to be noise."
        ),
        call_site="app.services.alert_body_ai_service",
    ),
    Purpose(
        key="alert_analysis_manual",
        label="Manual alert body investigation",
        description=(
            "An alert body submitted on the Alert body investigation page, "
            "which runs the full pipeline: SIEM log retrieval, this "
            "detection's history on the estate, indicator enrichment and the "
            "sectioned report. Somebody chose to run it, so it is usually "
            "worth a better model."
        ),
        call_site="app.services.alert_body_ai_service",
    ),
    Purpose(
        key="assistant_alert_analysis",
        label="AI assistant — pasted logs and alerts",
        description=(
            "The AI assistant's alert analysis: raw logs or an alert an "
            "analyst pasted into the assistant, with no pipeline around it — "
            "no SIEM retrieval, no detection history, no indicator "
            "enrichment. The model sees only what was pasted, so this job "
            "leans on the model's own reading more than any other here. It "
            "answers in two short paragraphs — what the lines show, then one "
            "disposition line — rather than the sectioned report the alert "
            "body page writes, because the sections that report fills come "
            "from a pipeline this surface does not have."
        ),
        call_site="app.services.assistant_service",
    ),
    Purpose(
        key="incident_correlation",
        label="Incident correlation",
        description=(
            "The assistant's incident_correlation mode: reading several alerts "
            "together and saying whether they are one incident."
        ),
        call_site="app.services.assistant_service",
    ),
    Purpose(
        key="case_story",
        label="Case story & case questions",
        description=(
            "The written reading of a correlated case, and an analyst's "
            "follow-up questions about it. Returns structured output, so a "
            "model that cannot follow a schema will fail this job outright."
        ),
        call_site="app.services.investigation_case_story_service",
    ),
    Purpose(
        key="attack_mapping",
        label="ATT&CK narrative mapping",
        description=(
            "The constrained pass that reads an alert's narrative for "
            "technique evidence the deterministic matcher cannot see."
        ),
        call_site="app.services.attack_ai_service",
    ),
    Purpose(
        key="email_interpretation",
        label="Email investigation",
        description=(
            "One call after the deterministic checks on a submitted email, "
            "over the suspicious URLs and attachments only."
        ),
        call_site="app.services.email_ai_interpreter_service",
    ),
    Purpose(
        key="screenshot_form_detection",
        label="Screenshot form detection",
        description=(
            "Vision: finding data-entry forms in a screenshot. Sends images "
            "and parses a schema through the OpenAI Responses API, and that "
            "module has no Anthropic path — so the model can be changed here "
            "but the provider cannot."
        ),
        call_site="app.services.screenshot_form_detection_service",
        supported_vendors=("openai",),
    ),
)

PURPOSES_BY_KEY: dict[str, Purpose] = {p.key: p for p in PURPOSES}

#: Where a resolved model came from. Three distinct states, never collapsed:
#: an absent assignment, an assignment that was honoured, and an assignment
#: that could not be.
FROM_ASSIGNMENT = "assignment"
FROM_ENV = "env_default"
FROM_BUILTIN = "builtin_default"


@dataclass(frozen=True)
class Resolution:
    """The model for one job, and the provenance of that answer."""

    purpose: str
    vendor: str
    model: str
    source: str
    #: Set only when an assignment existed and was not used. Null is not "it
    #: was fine" by default — it is "there was nothing to explain".
    reason: str | None = None

    @property
    def assigned(self) -> bool:
        return self.source == FROM_ASSIGNMENT

    def as_json(self) -> dict[str, Any]:
        return {
            "purpose": self.purpose,
            "vendor": self.vendor,
            "model": self.model,
            "source": self.source,
            "reason": self.reason,
        }


def configured_vendor_keys(settings: Any) -> list[str]:
    """Vendors with a credential set, in preference order.

    This is what "every vendor I have configured" means: the key is present or
    the vendor is not offered. Nothing here reports a vendor as available
    because it is in `VENDORS`.
    """
    return [
        v.key
        for v in VENDORS
        if str(getattr(settings, v.key_field, "") or "").strip()
    ]


def vendor_of_model(model: str) -> str | None:
    """Which vendor a bare model id belongs to, or None if it is not decidable.

    Mirrors the dispatch already in `AssistantService._call_with_fallback`
    (`startswith("claude-")` → Anthropic, else OpenAI) rather than adding a
    second, differently-behaved rule. Returns None for an empty string so a
    blank cannot be read as OpenAI.
    """
    text = str(model or "").strip()
    if not text:
        return None
    for vendor in VENDORS:
        if vendor.id_prefix and text.startswith(vendor.id_prefix):
            return vendor.key
    return "openai"


def default_for(vendor_key: str, settings: Any) -> tuple[str, str]:
    """`(model, source)` for a vendor with nothing assigned to the job.

    The env var first, then the built-in literal — the same order every call
    site already used, kept so this module changes *where* the decision is made
    without changing what an unconfigured deployment does.
    """
    vendor = VENDORS_BY_KEY.get(vendor_key)
    if vendor is None:
        return "", FROM_BUILTIN
    configured = str(getattr(settings, vendor.model_field, "") or "").strip()
    if configured:
        return configured, FROM_ENV
    return vendor.builtin_model, FROM_BUILTIN


def resolve(
    purpose: str,
    *,
    assignments: Mapping[str, Mapping[str, Any]] | None,
    settings: Any,
) -> Resolution:
    """The model for one job. Pure: no I/O, so both sessions can use it.

    `assignments` is `{purpose_key: {"vendor": ..., "model": ...}}` as read
    from the database. An unknown purpose is resolved rather than raised on —
    a job whose key was renamed must keep running on the default, not stop.
    """
    rows = assignments or {}
    row = rows.get(purpose) or {}
    assigned_vendor = str(row.get("vendor") or "").strip()
    assigned_model = str(row.get("model") or "").strip()
    available = configured_vendor_keys(settings)

    # Nothing chosen for this job: the deployment-wide default, by the same
    # preference order the call sites used (OpenAI first, Anthropic second).
    if not assigned_vendor and not assigned_model:
        fallback_vendor = available[0] if available else VENDORS[0].key
        model, source = default_for(fallback_vendor, settings)
        return Resolution(purpose=purpose, vendor=fallback_vendor, model=model, source=source)

    vendor_key = assigned_vendor or (vendor_of_model(assigned_model) or VENDORS[0].key)

    if vendor_key not in VENDORS_BY_KEY:
        fallback_vendor = available[0] if available else VENDORS[0].key
        model, source = default_for(fallback_vendor, settings)
        return Resolution(
            purpose=purpose, vendor=fallback_vendor, model=model, source=source,
            reason=(
                f"{assigned_vendor!r} is not a provider this build knows, so the "
                "deployment default was used instead."
            ),
        )

    # The state worth separating: somebody chose this vendor and its key has
    # since been removed from the environment. Falling through silently would
    # make Settings show a choice the platform is not honouring.
    if vendor_key not in available:
        label = VENDORS_BY_KEY[vendor_key].label
        if not available:
            model, source = default_for(vendor_key, settings)
            return Resolution(
                purpose=purpose, vendor=vendor_key, model=assigned_model or model,
                source=FROM_ASSIGNMENT if assigned_model else source,
                reason=(
                    f"{label} has no API key set, and neither does any other "
                    "provider, so no model call can succeed for this job."
                ),
            )
        fallback_vendor = available[0]
        model, source = default_for(fallback_vendor, settings)
        return Resolution(
            purpose=purpose, vendor=fallback_vendor, model=model, source=source,
            reason=(
                f"{label} is selected for this job but its API key is not set, "
                f"so {VENDORS_BY_KEY[fallback_vendor].label} answered instead."
            ),
        )

    if assigned_model:
        return Resolution(
            purpose=purpose, vendor=vendor_key, model=assigned_model,
            source=FROM_ASSIGNMENT,
        )

    # A vendor was chosen but no specific model: that is a real choice — "use
    # Anthropic for this job, whatever model Anthropic is set to."
    model, source = default_for(vendor_key, settings)
    return Resolution(purpose=purpose, vendor=vendor_key, model=model, source=source)


# --- reading the stored choices ---------------------------------------------
#
# Two accessors because the callers live on both sides: the API resolves with
# an AsyncSession it already holds, the Celery tasks and the services they call
# are synchronous. Both return the same `{purpose: {vendor, model}}` mapping and
# hand it to the same pure `resolve()`, so the two paths cannot drift in how
# they interpret a row — only in how they fetch one.


def _rows_to_mapping(rows: Any) -> dict[str, dict[str, Any]]:
    return {
        str(row.purpose): {"vendor": row.vendor, "model": row.model}
        for row in rows
    }


def assignments_sync() -> dict[str, dict[str, Any]]:
    """Every stored choice, read with a synchronous session.

    Never raises. A model call must not fail because this table could not be
    read — it falls back to the deployment default, which is what every call
    site did before this module existed. The failure is logged rather than
    swallowed silently, because "everything is on the default" and "the
    database refused" look identical from the outside.
    """
    try:
        from sqlalchemy import select
        from sqlalchemy.orm import Session

        from app.db.session import sync_engine
        from app.models.database import AIModelAssignment

        with Session(sync_engine) as db:
            return _rows_to_mapping(db.execute(select(AIModelAssignment)).scalars())
    except Exception as exc:  # noqa: BLE001
        logger.warning(
            "Could not read AI model assignments (%s: %s); using deployment defaults",
            type(exc).__name__, exc,
        )
        return {}


async def assignments_async(db: Any) -> dict[str, dict[str, Any]]:
    """Every stored choice, read with the caller's AsyncSession."""
    from sqlalchemy import select

    from app.models.database import AIModelAssignment

    result = await db.execute(select(AIModelAssignment))
    return _rows_to_mapping(result.scalars())


def resolve_sync(purpose: str, settings: Any | None = None) -> Resolution:
    """The model for one job, for a synchronous call site.

    This is what the six call sites use. `settings` is accepted so a caller
    that already holds one does not fetch a second.
    """
    if settings is None:
        from app.config import get_settings

        settings = get_settings()
    return resolve(purpose, assignments=assignments_sync(), settings=settings)
