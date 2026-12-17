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
        return {"status": COMPLETED, "queries": len(payload.get("queries") or [])}
    except Exception as exc:  # noqa: BLE001
        logger.exception("Deep investigation failed for run %s", run_id)
        _write(run_uuid, status=FAILED, step="failed", completed_at=_now(),
               error=f"{type(exc).__name__}: {exc}")
        return {"status": FAILED, "reason": str(exc)}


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
