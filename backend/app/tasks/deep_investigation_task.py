"""The gathering stage, run on demand for one alert.

Why on demand rather than for every alert
-----------------------------------------
The stage asks several queries per alert and, on the agent hop, a model call.
c00 alone holds 27,468 runs. Running it on every ingest would multiply the
cost of the whole feed to benefit the small number of alerts an analyst
actually opens, so it is triggered per alert by the person looking at it.

It also breaks a deadlock. `docs/design/context-gathering-stage.md` §6 gates
the agent on "the playbook has run for a week", and the playbook had never run
at all — nothing in `app/` imported the package. A week of data cannot accrue
from a stage nothing calls, so the gate could never open. An on-demand trigger
produces that data from real alerts, at a volume somebody chose.

What is stored, and where
-------------------------
On `alert_body_investigation_runs.result_json["deep_investigation"]`, not a
new table. The record is bounded — `QueryOutcome.as_json()` carries counts and
reasons, never the events themselves — so it does not grow with the size of
the window it read.

Progress is written to the same place as each query finishes, because the
stage takes tens of seconds against a real cluster and "something is running"
is not an answer to "where is it now".
"""

from __future__ import annotations

import logging
import uuid
from datetime import datetime, timezone
from typing import Any

from sqlalchemy.orm import Session

from app.db.session import sync_engine
from app.models.database import AlertBodyInvestigationRun
from app.tasks.celery_app import celery_app

logger = logging.getLogger(__name__)

#: The key the record and its progress live under.
FIELD = "deep_investigation"

QUEUED = "queued"
RUNNING = "running"
COMPLETED = "completed"
FAILED = "failed"


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _write(run_uuid: uuid.UUID, **changes: Any) -> dict[str, Any] | None:
    """Merge into `result_json[FIELD]` and commit.

    Re-read and re-assigned whole rather than mutated in place: SQLAlchemy
    does not see a mutation inside a JSONB dict, and a progress update nobody
    can read is the same as no progress update.
    """
    with Session(sync_engine) as db:
        run = db.get(AlertBodyInvestigationRun, run_uuid)
        if run is None:
            return None
        result = dict(run.result_json or {})
        current = dict(result.get(FIELD) or {})
        current.update(changes)
        result[FIELD] = current
        run.result_json = result
        db.commit()
        return current


def state_of(run: Any) -> dict[str, Any]:
    """What the stage has done for this run, for an API that polls."""
    return dict((run.result_json or {}).get(FIELD) or {})


@celery_app.task(
    bind=True,
    name="tasks.run_deep_investigation",
    time_limit=900,
    soft_time_limit=840,
)
def run_deep_investigation_task(self, run_id: str) -> dict[str, Any]:
    """Gather context for one alert and record every query it asked."""
    from app.services.alert_field_service import (
        entity_of, event_time_of, extract_alert_fields,
    )
    from app.services.alert_payload_service import document_in_text
    from app.services.context_gathering import live_registry, loop as gathering

    run_uuid = uuid.UUID(str(run_id))
    started = _now()
    _write(run_uuid, status=RUNNING, step="reading the alert",
           started_at=started, queries=[], error=None)

    with Session(sync_engine) as db:
        run = db.get(AlertBodyInvestigationRun, run_uuid)
        if run is None:
            logger.warning("Deep investigation asked for unknown run %s", run_id)
            return {"status": FAILED, "reason": "run not found"}
        alert_body = run.alert_body or ""
        tenant_id = run.tenant_id
        stored_time = run.event_time

    try:
        # The same rescue the ingest path applies, so a run stored before that
        # existed is gathered on the corrected body rather than the one whose
        # selectors carried `_source` punctuation.
        rescued = document_in_text(alert_body)
        body = rescued["alert_body"] if rescued else alert_body
        fields = extract_alert_fields(
            body,
            rule_id=(rescued or {}).get("detection_rule_id"),
            rule_name=(rescued or {}).get("detection_rule_name"),
        )
        host, user = entity_of(fields)
        event_time = event_time_of(body) or stored_time

        registry, absences = live_registry.build(tenant_id, alert_time=event_time)
        if not registry:
            # Not an empty record: a record with no queries and no reason
            # reads as "there was nothing to find".
            _write(run_uuid, status=COMPLETED, step="nothing to query",
                   completed_at=_now(), absences=absences, record=None,
                   queries=[],
                   summary="No source could be queried for this client.")
            return {"status": COMPLETED, "queries": 0}

        selectors = {
            key: value for key, value in (("host", host), ("user", user)) if value
        }
        if not selectors:
            _write(run_uuid, status=COMPLETED, step="no selectors",
                   completed_at=_now(), absences=absences, record=None,
                   queries=[],
                   summary=("This alert named neither a device nor an account, "
                            "so there was no key to gather context on."))
            return {"status": COMPLETED, "queries": 0}

        asked: list[dict[str, Any]] = []

        def progress(phase: str, outcome: Any) -> None:
            if outcome is not None:
                asked.append(outcome.as_json())
                _write(run_uuid, queries=list(asked),
                       step=f"finished {outcome.template}")
            else:
                _write(run_uuid, step=_phrase(phase))

        record = gathering.gather(
            tenant_id=tenant_id,
            investigation_id=str(run_uuid),
            alert_fields=fields,
            selectors=selectors,
            registry=registry,
            event_time=event_time,
            progress=progress,
        )
        payload = record.as_json()
        _write(
            run_uuid, status=COMPLETED, step="done", completed_at=_now(),
            record=payload, queries=payload.get("queries") or [],
            absences=absences, error=None,
            summary=_summary(payload),
        )
        # Written only after the record is stored, so the re-analysis that
        # rewrites `result_json` is staged from a payload that already holds
        # the gathering — and carries it forward instead of erasing it.
        handoff = _send_the_log_events(run_uuid)
        _write(run_uuid, reanalysis=handoff)
        return {
            "status": COMPLETED,
            "queries": len(payload.get("queries") or []),
            "reanalysis": handoff.get("requested"),
        }
    except Exception as exc:  # noqa: BLE001
        logger.exception("Deep investigation failed for run %s", run_id)
        _write(run_uuid, status=FAILED, step="failed", completed_at=_now(),
               error=f"{type(exc).__name__}: {exc}")
        return {"status": FAILED, "reason": str(exc)}


def _send_the_log_events(run_uuid: uuid.UUID) -> dict[str, Any]:
    """Pin the events the ranking chose and analyse the alert again.

    Why this is here at all
    -----------------------
    Gathering answered queries against the estate, and the report still read
    "Alert body only — no log events were sent". Measured on run
    `10d03dc7`: the log search collected **500 events**, the ranking selected
    10 of them and built a 3,223-token digest against a 6,000-token budget —
    and `alert_log_ai_autosend` is False, so `sent_refs` was `[]` and none of
    it reached the model. The ranking was never the bottleneck; the switch
    downstream of it was.

    That switch is off for a measured reason: sending automatically cost
    +15.6% input tokens on **every** alert, overwhelmingly noise. So this does
    not flip it. `alert_log_prompt.build(..., only_pinned=not autosend)` keeps
    sending **pinned** refs with autosend off, which is the on-demand door
    already built into the prompt builder. Pressing Gather is the analyst
    action that opens it, for this one alert, at a cost someone chose.

    Returns a record of what it decided, stored beside the queries. It never
    raises: a gathering that succeeded is not reported as failed because the
    hand-off could not be staged.
    """
    from app.services import alert_reanalysis

    try:
        with Session(sync_engine) as db:
            run = db.get(AlertBodyInvestigationRun, run_uuid)
            if run is None:
                return {"requested": False, "reason": "The run is gone."}
            # A run still being analysed has no settled ranking to read, and
            # queueing it again here would race the analysis in flight.
            if str(run.status or "") not in ("completed", "failed"):
                return {
                    "requested": False,
                    "reason": (
                        "The first analysis was still running, so its ranking "
                        "was not final. Re-analyse to send the log events."
                    ),
                }
            refs, why_not = alert_reanalysis.ranked_refs(run.result_json)
            if why_not:
                return {"requested": False, "reason": why_not}

            payload, request_id = alert_reanalysis.stage(
                run.result_json,
                pinned_refs=refs,
                # Not a username: no person is signed in to a Celery task. It
                # says which mechanism asked, so the kept verdict records
                # whether a human or the gathering stage superseded it.
                requested_by="gathering stage",
                reason="log events pinned by the gathering stage",
            )
            run.result_json = payload
            run.status = "queued"
            run.completed_at = None
            db.commit()

        from app.tasks.alert_body_task import run_alert_body_investigation_task

        run_alert_body_investigation_task.delay(str(run_uuid))
        return {
            "requested": True,
            "request_id": request_id,
            "pinned": len(refs),
            "reason": (
                f"{len(refs)} ranked log event(s) pinned and the alert sent "
                "back for analysis with them in context."
            ),
        }
    except Exception as exc:  # noqa: BLE001
        logger.exception("Could not stage re-analysis for run %s", run_uuid)
        return {
            "requested": False,
            "reason": f"Could not stage the re-analysis: {type(exc).__name__}: {exc}",
        }


def _phrase(phase: str) -> str:
    """The step, in words an analyst reads rather than a phase id."""
    if phase == "playbook":
        return "running the playbook for this event class"
    if phase == "agent":
        return "deciding what is still missing"
    if ":" in phase:
        stage, template = phase.split(":", 1)
        lead = "playbook" if stage == "playbook" else "follow-up"
        return f"{lead} query: {template}"
    return phase


def _summary(payload: dict[str, Any]) -> str:
    """One line naming what was asked and what answered.

    Both numbers, because "5 queries" alone cannot distinguish a stage that
    answered everything from one where the cluster refused every call — and
    on this deployment roughly one search in six returns HTTP 500.
    """
    queries = payload.get("queries") or []
    answered = sum(1 for q in queries if q.get("status") == "collected")
    failed = sum(1 for q in queries if q.get("status") == "check_failed")
    parts = [f"{len(queries)} quer{'y' if len(queries) == 1 else 'ies'} asked",
             f"{answered} answered"]
    if failed:
        parts.append(f"{failed} could not be read")
    return ", ".join(parts) + "."
