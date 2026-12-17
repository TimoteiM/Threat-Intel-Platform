"""Staging a re-analysis of an alert run: the part both callers share.

Two things ask for a re-analysis — the analyst's button
(`POST /alert-investigations/{run_id}/reanalyse`) and the gathering stage,
which pins the events its ranking chose so the model actually sees them. They
run against different session types (async in the route, sync in the Celery
task), so this module holds the part that is neither: the payload arithmetic.

That arithmetic is worth having in one place. A re-analysis rewrites
`result_json` wholesale, and the endpoint's docstring records a CAPE report
lost exactly that way. Keeping the previous verdict, recording who asked and
what they pinned, is the promise the endpoint makes; a second copy of it in the
task would be the one that goes stale.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any, Sequence

#: Upper bound on pinned refs. The digest is budgeted in tokens downstream, so
#: this is not the cost control — it stops a caller handing over a whole window
#: and calling it a selection.
MAX_PINNED = 50

#: How many superseded verdicts are kept. Matches what the endpoint kept.
KEEP_ANALYSES = 5


def stage(
    existing: dict[str, Any] | None,
    *,
    pinned_refs: Sequence[str] = (),
    requested_by: str,
    reason: str,
    extra_fields: Sequence[str] = (),
    log_filters: Any = None,
) -> tuple[dict[str, Any], str]:
    """Return `(payload, request_id)` for a run about to be analysed again.

    `payload` is the new `result_json`: the caller assigns it, sets the run
    back to queued and enqueues the task. Nothing here touches the database,
    which is why both the async route and the sync task can use it.
    """
    payload = dict(existing or {})
    history = list(payload.get("previous_analyses") or [])
    # `ai_report` is the key the pipeline writes. Reading `assistant_report`
    # alone preserved a null for every re-analysis, so "the previous verdict is
    # kept" was true of the row and false of its contents.
    superseded = payload.get("ai_report") or payload.get("assistant_report") or {}
    history.append({
        "superseded_at": datetime.now(timezone.utc).isoformat(),
        "by": str(requested_by or "unknown"),
        "reason": reason,
        "verdict": (
            payload.get("overall_verdict")
            or (payload.get("summary") or {}).get("overall_verdict")
        ),
        "risk_score": (payload.get("summary") or {}).get("highest_risk_score"),
        "report_markdown": superseded.get("report_markdown"),
        "log_selection": superseded.get("log_selection"),
    })
    payload["previous_analyses"] = history[-KEEP_ANALYSES:]

    request_id = uuid.uuid4().hex
    payload["reanalysis"] = {
        # Identifies this request exactly, so a caller polling for its result
        # can tell it apart from the answer that was already there.
        "request_id": request_id,
        "requested_by": str(requested_by or "unknown"),
        "requested_at": datetime.now(timezone.utc).isoformat(),
        "pinned_refs": [str(r) for r in pinned_refs][:MAX_PINNED],
        # The analyst's own view: the document fields they added as columns and
        # the filters they narrowed with, so the model is shown what they were
        # actually reading.
        "extra_fields": list(extra_fields or ()),
        "log_filters": log_filters,
    }
    return payload, request_id


def ranked_refs(existing: dict[str, Any] | None) -> tuple[list[str], str | None]:
    """The refs a completed ranking chose, and why there are none.

    Returns `(refs, reason)`. `reason` is None when refs were found; otherwise
    it says which of the several different nothings this is, because "no
    events" and "no ranking has run" lead an analyst to different next steps.
    `refs` is empty whenever `reason` is set.

    Read from the stored selection rather than re-ranking: the ranking already
    ran at analysis time, inside the budget, and its output is recorded. The
    events themselves are not in `result_json`, only their `index:id` refs,
    which is exactly what pinning needs.
    """
    report = (existing or {}).get("ai_report") or {}
    selection = report.get("log_selection")
    if not isinstance(selection, dict):
        return [], (
            "No log ranking has run for this alert yet, so there is nothing to "
            "pin. The analysis has to complete before its events can be sent."
        )
    found = int(selection.get("events_found") or 0)
    if not found:
        return [], (
            "The log search returned no events for this alert, so there is "
            "nothing to send the analyst model."
        )
    refs = [str(r) for r in (selection.get("selected_refs") or []) if str(r).strip()]
    if not refs:
        return [], (
            f"{found} event(s) were retrieved but the ranking selected none of "
            "them, so there is nothing to pin."
        )
    already = {str(r) for r in (selection.get("sent_refs") or [])}
    if already and set(refs) <= already:
        return [], (
            "The analyst model has already been sent these events; "
            "re-analysing would repeat the same call."
        )
    return refs[:MAX_PINNED], None
