"""Celery task that investigates every indicator found in a pasted alert body."""

from __future__ import annotations

import json
import logging
import time
import uuid
from collections.abc import Callable
from datetime import datetime, timezone
from typing import Any

from sqlalchemy.orm import Session

from app.db.session import sync_engine
from app.models.database import AlertBodyInvestigationRun
from app.services.alert_body_investigation_service import run_alert_body_investigation
from app.tasks.celery_app import celery_app

logger = logging.getLogger(__name__)

#: Keys written at ingest or by another task that the analysis must carry
#: forward. The pipeline builds a fresh payload and `_update_run` replaces
#: `result_json` wholesale, so anything absent from this tuple is deleted by
#: every analysis and every re-analysis. It is a hand-maintained registry:
#: adding a key elsewhere in the payload and not here loses it silently, with
#: no error anywhere. Named rather than inline so a test can read it.
CARRIED_THROUGH_REANALYSIS: tuple[str, ...] = (
    "alert_body_chars",
    "analysed_body_chars",
    "alert_body_truncated_for_analysis",
    # These went the same way the size facts did: written at ingest and
    # gone the moment the run finished. alert_fields is what a
    # suppression is built from and what names the sending platform, so
    # losing it left the Suppress button re-parsing the body and the
    # source invisible on every completed run.
    "alert_fields",
    "entity",
    "alert_source",
    "alert_client",
    "alert_kind",
    "event_time",
    "suppressed_by_exclusion",
    # Which of the two alert jobs this is, for model selection. Written once
    # at ingest and never recomputed, so losing it here would silently move
    # every re-analysed alert onto the other job's model.
    "submitted_by_kind",
    # A re-analysis rewrites the payload wholesale, so anything the
    # request itself recorded has to be carried or it is lost by the
    # run it asked for. `previous_analyses` is the kept verdict the
    # endpoint promised not to overwrite; losing it here would make
    # that promise false in exactly the case it was made for.
    "previous_analyses",
    "reanalysis",
    # The gathering stage runs in its own task, on its own clock. An
    # analyst who presses Gather and then re-analyses — or who presses
    # it while the first analysis is still running — had the whole
    # record erased here, queries, absences and progress alike. It is
    # written by a different task, so nothing in this one rebuilds it.
    "deep_investigation",
    # A withdrawn verdict. `verdict_history_service` writes it here precisely
    # so the run cannot go on asserting a conclusion that was retracted —
    # losing it would resurrect the old verdict with no notice that anyone had
    # taken it back, which is the contradiction that module exists to prevent.
    # Found by enumerating the key universe before enabling automatic
    # re-analysis, not by reading this list: it was the ONE key of 36 in
    # production that was neither carried here nor rebuilt by the pipeline.
    "superseded",
)

#: What the pipeline builds fresh on every run. Named so `_dropped_keys` can
#: tell "this analysis recomputed it" from "this analysis deleted it".
#:
#: Deliberately NOT used to carry keys forward. Carrying an *output* would be
#: worse than losing it: an analysis whose AI call failed would keep showing
#: the previous run's verdict as though it were this one's.
REBUILT_BY_ANALYSIS: frozenset[str] = frozenset({
    "ai_report", "analysis_loop", "attack_assessment", "completed_at",
    "context", "duration_ms",
    "event_reports", "exclusions", "extraction", "external_ref",
    "indicator_reports", "indicator_summary", "log_context",
    "prior_investigations", "reports", "run_id", "schema_version", "source",
    "spawned_investigations", "started_at", "summary", "watchlist",
})


def _dropped_keys(previous: dict[str, Any] | None, payload: dict[str, Any]) -> list[str]:
    """Keys this analysis is about to delete that nobody declared.

    `CARRIED_THROUGH_REANALYSIS` is a hand-maintained registry, and the rule
    for those here is that a hand-kept list is acceptable only where something
    fails when it is incomplete. Nothing failed: a key added elsewhere in the
    payload simply vanished on the next analysis, silently, with no error.

    This does not fix the registry — it makes it loud. Deriving the list would
    mean carrying outputs forward, which is the worse bug. So the list stays
    explicit and anything outside it is reported by name.
    """
    return sorted(
        set(previous or {}) - set(payload) - set(CARRIED_THROUGH_REANALYSIS) - REBUILT_BY_ANALYSIS
    )

TERMINAL_STATUSES = {"completed", "failed", "cancelled"}


def _load_run(run_uuid: uuid.UUID) -> AlertBodyInvestigationRun | None:
    with Session(sync_engine) as db:
        run = db.get(AlertBodyInvestigationRun, run_uuid)
        if run:
            db.expunge(run)
        return run


def _is_cancelled(run_uuid: uuid.UUID) -> bool:
    with Session(sync_engine) as db:
        run = db.get(AlertBodyInvestigationRun, run_uuid)
        return bool(run and str(run.status or "").lower() == "cancelled")


def _loop_progress_writer(run_uuid: uuid.UUID) -> "Callable[[dict[str, Any]], None]":
    """A callback that publishes the analysis loop's state onto the run.

    The page polls this run every four seconds while it is active, so the loop
    becomes watchable by writing where that poll already reads — no socket, no
    second transport, and nothing to keep in step with the finished payload.

    Three properties, each of which cost something to learn elsewhere:

    * **Throttled.** The loop emits after every stage *and* every test, which
      is tens of writes on a run whose own analysis is one row. At most one
      write a second, and the final state of a round always lands because the
      status change forces it through.
    * **Merged, not assigned.** `result_json` is replaced wholesale by the
      analysis when it finishes; writing the loop into a copy and reassigning
      is what makes SQLAlchemy notice the change at all, and reading the row
      fresh each time is what stops this clobbering a concurrent write.
    * **Silent on failure.** A progress write that raises must not fail an
      analysis. The loop already guards its callback; this guards it again,
      because the thing being protected is a verdict.
    """
    last = {"at": 0.0}

    def publish(state: dict[str, Any]) -> None:
        now = time.monotonic()
        terminal = str(state.get("status") or "") in ("complete", "failed")
        if not terminal and now - last["at"] < 1.0:
            return
        last["at"] = now
        try:
            with Session(sync_engine) as db:
                run = db.get(AlertBodyInvestigationRun, run_uuid)
                if run is None or str(run.status or "").lower() == "cancelled":
                    return
                payload = dict(run.result_json or {})
                payload["analysis_loop"] = json.loads(json.dumps(state, default=str))
                run.result_json = payload
                db.add(run)
                db.commit()
        except Exception as exc:  # noqa: BLE001 — progress is never worth a run
            logger.debug("Could not publish analysis loop progress: %s", exc)

    return publish


def _update_run(run_uuid: uuid.UUID, **fields: Any) -> bool:
    with Session(sync_engine) as db:
        run = db.get(AlertBodyInvestigationRun, run_uuid)
        if not run:
            return False
        if str(run.status or "").lower() == "cancelled":
            return False
        for key, value in fields.items():
            setattr(run, key, value)
        db.commit()
        return True


@celery_app.task(
    bind=True,
    name="tasks.run_alert_body_investigation",
    time_limit=1800,
    soft_time_limit=1740,
)
def run_alert_body_investigation_task(
    self,
    run_id: str,
    *,
    requested_collectors: list[str] | None = None,
    max_indicators: int = 30,
    run_ip_lookup: bool = True,
    run_ai: bool = True,
    include_raw_evidence: bool = False,
    reuse_prior_investigations: bool | None = None,
    spawn_investigations: bool | None = None,
) -> str:
    try:
        parsed_id = uuid.UUID(run_id)
    except ValueError:
        logger.error("Invalid alert-body run_id: %s", run_id)
        return run_id

    run = _load_run(parsed_id)
    if not run:
        logger.error("Alert-body investigation run not found: %s", run_id)
        return run_id
    if str(run.status or "").lower() in TERMINAL_STATUSES:
        logger.info("Alert-body run %s already %s — skipping", run_id, run.status)
        return run_id

    alert_body = run.alert_body
    context = run.context
    title = run.title
    _update_run(parsed_id, status="processing")

    # **Published before any work starts.** The page polls this run every four
    # seconds; until this existed its first several polls returned a payload
    # with no `analysis_loop` key, so the panel appeared only once the loop
    # did — 17 to 19 seconds in on two measured runs, which is why it read as
    # "only shown after the result". Now the view exists first and fills in.
    from app.services import alert_analysis_loop as _loop
    loop_progress = _loop_progress_writer(parsed_id)
    loop_state = _loop.new_state()
    loop_progress(loop_state)

    try:
        # Before the analyst, not after. Retrieving the window afterwards is
        # what left every verdict written without the logs beside it — the same
        # ordering mistake the CAPE sandbox made, and with the same symptom: a
        # populated panel next to a conclusion that never read it.
        _loop.mark_preflight(loop_state, "log_context", "running", emit=loop_progress)
        log_context, log_row_id = _collect_log_context(parsed_id, run)
        _loop.mark_preflight(
            loop_state, "log_context",
            _log_context_stage_status(log_context),
            detail=_log_context_detail(log_context),
            emit=loop_progress,
        )

        payload = run_alert_body_investigation(
            alert_body=alert_body,
            log_context=log_context,
            run_id=run_id,
            title=title,
            context=context,
            requested_collectors=requested_collectors,
            max_indicators=max_indicators,
            run_ip_lookup=run_ip_lookup,
            run_ai=run_ai,
            include_raw_evidence=include_raw_evidence,
            reuse_prior_investigations=reuse_prior_investigations,
            spawn_investigations=spawn_investigations,
            is_cancelled=lambda: _is_cancelled(parsed_id),
            # Written at ingest; this is what a suppression is matched on.
            alert_fields=(run.result_json or {}).get("alert_fields"),
            # The customer. Per-tenant integrations resolve their credential
            # from this, so before it was threaded through, a verified Falcon
            # contributed to no verdict at all.
            tenant_id=run.tenant_id,
            ai_purpose=_ai_purpose_of(run),
            # Which detection fired, read off the stored row rather than
            # re-derived from the body. The history lookup groups by these two
            # columns, so taking them from anywhere else would be a second
            # parser whose disagreements with this one are silent — the
            # lookup would return rows for a key the run is not filed under.
            detection_rule_id=run.detection_rule_id,
            detection_name=run.detection_name,
            # Written at ingest, and the only reliable source: the log
            # context resolves a host only when collection succeeded.
            entity_host=run.entity_host,
            event_time=run.event_time,
            # Publishes each stage onto the run as it finishes, so the
            # page polling this run shows the work instead of a spinner.
            loop_progress=loop_progress,
            loop_state=loop_state,
        )
        summary = payload.get("summary") or {}
        # The sender's own reference travels with the run, so their callback and
        # their ticket line up.
        payload["external_ref"] = (run.result_json or {}).get("external_ref")
        # The pipeline builds a fresh payload, so anything recorded at ingest is
        # otherwise lost the moment the run finishes. These say how much of a
        # large log was actually scanned — exactly the facts a reader needs when
        # the body runs to megabytes, and exactly the ones that vanished.
        for carried in CARRIED_THROUGH_REANALYSIS:
            if carried in (run.result_json or {}):
                payload[carried] = (run.result_json or {})[carried]
        # Anything about to be deleted that nobody declared. Now that a closed
        # window re-analyses on its own, this runs ~44 times a day instead of
        # only when an analyst asks, so an undeclared key would be erased
        # across the estate before anyone noticed it existed.
        dropped = _dropped_keys(run.result_json, payload)
        if dropped:
            logger.warning(
                "Run %s: analysis is deleting result_json key(s) that are neither "
                "rebuilt nor carried: %s. Add them to CARRIED_THROUGH_REANALYSIS "
                "or to REBUILT_BY_ANALYSIS.",
                parsed_id, ", ".join(dropped),
            )
        # The stored summary, now that the analysis has run over it. Marking it
        # analysed here — after the verdict exists — is what makes
        # `new_logs_since_analysis` mean something later.
        payload["log_context"] = _finalise_log_context(parsed_id, log_row_id, payload)

        _update_run(
            parsed_id,
            status="completed",
            indicator_count=int(summary.get("indicators_total") or 0),
            # **No default.** `or "inconclusive"` turned "the summary recorded
            # no verdict" into a published verdict — the same shape as a
            # Pydantic `= []` making "found nothing" and "nobody looked" the
            # same bytes. `inconclusive` is a claim about the evidence; an
            # absent verdict is a claim about us, and the column is nullable
            # so it can say that.
            #
            # Measured before removing it: the default had **never fired** —
            # 0 rows carry a row-level verdict where `result_json` recorded
            # none, across 17,640 runs. So this changes no existing row and no
            # existing report. It disarms a trap rather than fixing damage,
            # which is why it is safe to do without a before/after.
            overall_verdict=(
                str(summary["overall_verdict"])
                if summary.get("overall_verdict") else None
            ),
            indicator_risk_score=int(summary.get("highest_risk_score") or 0),
            result_json=payload,
            completed_at=datetime.now(timezone.utc),
        )

        _record_alert_investigation(parsed_id, payload, run)
    except Exception as exc:
        logger.exception("Alert-body investigation failed: %s", run_id)
        _update_run(
            parsed_id,
            status="failed",
            result_json={
                "error": f"{type(exc).__name__}: {exc}",
                "external_ref": (run.result_json or {}).get("external_ref"),
                # A failed analysis is no reason to discard a gathering that
                # succeeded: the queries it asked are often how someone works
                # out why the analysis failed.
                **{
                    key: (run.result_json or {})[key]
                    for key in ("deep_investigation", "previous_analyses")
                    if key in (run.result_json or {})
                },
            },
            completed_at=datetime.now(timezone.utc),
        )

    _dispatch_callback(parsed_id)
    return run_id


def _ai_purpose_of(run: Any) -> str:
    """Which alert job this run is, for model selection.

    An alert posted over an API key by another platform and one a signed-in
    analyst submitted run the same pipeline, and until `submitted_by_kind` was
    recorded at ingest nothing downstream could tell them apart. The
    distinction is the whole point of having two purposes: the automatic job is
    one call per ingested alert including the overwhelming majority that are
    noise, and the manual one was asked for by a person.

    **Defaults to the manual job, deliberately.** Runs created before
    `submitted_by_kind` existed carry nothing, and so does the in-process path.
    Reading that absence as "automatic" would quietly move historical
    re-analyses onto whatever cheap model the high-volume job is assigned,
    which is the direction that loses information; defaulting to manual keeps
    them on the better one. Absence is not a value here either way, so it
    resolves to the job a person would have chosen.
    """
    kind = str((getattr(run, "result_json", None) or {}).get("submitted_by_kind") or "")
    return "alert_analysis_auto" if kind == "api_key" else "alert_analysis_manual"


def _dispatch_callback(run_uuid: uuid.UUID) -> None:
    """Hand a finished run to the callback deliverer, when the sender asked for one."""
    try:
        with Session(sync_engine) as db:
            run = db.get(AlertBodyInvestigationRun, run_uuid)
            if not run or not str(run.callback_url or "").strip():
                return
        # Imported here so the alert pipeline does not depend on the HTTP client
        # when nobody registered a callback.
        from app.tasks.alert_callback_task import deliver_alert_callback

        deliver_alert_callback.delay(str(run_uuid))
    except Exception as exc:
        logger.warning("Could not queue callback for alert run %s: %s", run_uuid, exc)


def _collect_log_context(run_uuid: uuid.UUID, run: Any) -> tuple[dict[str, Any] | None, Any]:
    """Retrieve the window and persist it, before anything analyses the alert.

    Returns (context for the analyst, stored row id). Both are None-safe: this
    is enrichment, and a log store that is down, unconfigured for this tenant,
    or still filling must leave the alert analysed and the verdict written.
    """
    from app.services import alert_log_context_store as store
    from app.services.alert_log_context_service import collect_for_alert
    from app.tasks.alert_log_followup_task import schedule_followup

    try:
        context = collect_for_alert(
            tenant_id=run.tenant_id,
            event_time=run.event_time,
            entity_host=run.entity_host,
            entity_user=run.entity_user,
            alert_body=run.alert_body,
            alert_fields=(run.result_json or {}).get("alert_fields") or {},
        )
        row_id = None
        merged_logs = None
        with Session(sync_engine) as db:
            row = store.save(db, run_uuid, context)
            if row is not None:
                row_id = row.id
                # The merged set, which is what the analyst is looking at. The
                # fresh retrieval alone is not: a window read twice does not
                # return exactly the same documents, and an event an analyst
                # picked from the view but which is absent from this read would
                # be dropped without a word. Measured — five of six picks
                # survived until this line existed.
                merged_logs = list(row.logs or [])
                if row.status in ("partial", "unavailable"):
                    schedule_followup(row)

        payload = context.as_dict()
        if merged_logs:
            payload["logs"] = merged_logs
        # What the selector needs and the retrieval does not carry.
        payload["alert_time"] = run.event_time.isoformat() if run.event_time else None
        payload["entity_host"] = run.entity_host
        payload["entity_user"] = run.entity_user
        # Events an analyst chose by hand, recorded by the re-analysis request.
        # Without this the picks were accepted, stored, and then ignored by the
        # run they were supposed to steer.
        reanalysis = ((run.result_json or {}).get("reanalysis") or {})
        payload["pinned_keys"] = list(reanalysis.get("pinned_refs") or [])
        # The fields and filters the analyst had on screen when they chose.
        # Same reason as the pins: accepted and stored is not the same as used,
        # and this is the hop where that difference used to be lost.
        payload["extra_fields"] = list(reanalysis.get("extra_fields") or [])
        payload["log_filters"] = list(reanalysis.get("log_filters") or [])
        return payload, row_id
    except Exception as exc:  # noqa: BLE001 — enrichment never fails an alert
        logger.warning("Log context for run %s could not be collected: %s", run_uuid, exc)
        return None, None


def _finalise_log_context(run_uuid: uuid.UUID, row_id: Any, payload: dict[str, Any]) -> dict[str, Any]:
    """The summary that travels on the run, once the analysis has been written."""
    from app.services import alert_log_context_store as store

    try:
        with Session(sync_engine) as db:
            row = store.for_run(db, run_uuid)
            if row is None:
                return {"status": "unavailable", "log_count": 0}
            # The verdict now exists and was formed over exactly these events.
            store.mark_analysed(db, row)
            summary = store.as_payload(row, include_logs=False)
            summary["logs_endpoint"] = f"/api/alert-investigations/{run_uuid}/logs"
            summary["ai_selection"] = (
                (payload.get("ai_report") or {}).get("log_selection")
                or (payload.get("assistant_report") or {}).get("log_selection")
                or payload.get("log_selection")
            )
            return summary
    except Exception as exc:  # noqa: BLE001
        logger.warning("Log context for run %s could not be finalised: %s", run_uuid, exc)
        return {"status": "unavailable", "log_count": 0}


def _record_alert_investigation(run_uuid: uuid.UUID, payload: dict, run: Any) -> None:
    """Write the investigation record for an alert. Fail-open, by contract.

    Same contract as the email one: a recording bug must never take an
    investigation down, and the loud half lives on the record —
    `incomplete_steps` names every step that failed to record, and the page
    says so above the chain.

    The actor is `automated_ingest` rather than `predates_attribution`, and
    the distinction is the point: an alert **arrives**, with no human
    submitting it. Claiming an actor existed and was not recorded would be
    false here, where it is true of an email upload.
    """
    try:
        from app.models.database import ACTOR_AUTOMATED_INGEST
        from app.services.alert_investigation_steps import derive
        from app.services.investigation_recorder import (
            InvestigationRecorder, persist_sync,
        )

        recorder = InvestigationRecorder(
            origin_surface="alert",
            origin_id=str(run_uuid),
            tenant_id=getattr(run, "tenant_id", None),
            actor_kind=ACTOR_AUTOMATED_INGEST,
        )
        derive(payload or {}, recorder)
        summary = (payload or {}).get("summary") or {}
        verdict = str(summary.get("overall_verdict") or "") or None
        with Session(sync_engine) as db:
            persist_sync(recorder, db, verdict=verdict)
    except Exception:  # noqa: BLE001
        logger.exception("investigation record not written for alert %s", run_uuid)


#: The collector's own status word, mapped to the progress view's vocabulary.
#:
#: Mapped rather than inferred from a count, because inferring is what broke
#: the first version: it read `events_found`, which the stored block does not
#: carry — the key is `log_count` — so a window holding 598 events displayed
#: as "empty" on every run. The collector already says which of its five
#: outcomes it was; asking it beats deriving it from a field that may not be
#: the one it writes.
_LOG_CONTEXT_STAGE_STATUS: dict[str, str] = {
    "collected": "complete",
    "partial": "complete",
    "empty": "empty",
    "skipped": "skipped",
    "unavailable": "failed",
    "failed": "failed",
    "boundary_unavailable": "failed",
}


def _log_context_stage_status(log_context: dict[str, Any] | None) -> str:
    """Where log retrieval got to, for the progress view.

    An unmapped status becomes `failed` rather than `complete`: a word this
    code does not recognise is not evidence that the step worked.
    """
    status = str((log_context or {}).get("status") or "unavailable")
    return _LOG_CONTEXT_STAGE_STATUS.get(status, "failed")


def _log_event_count(log_context: dict[str, Any] | None) -> int | None:
    """How many events were retrieved, under either spelling.

    `log_count` is what the stored block carries and `events_found` is what
    the in-flight dict has used; reading one and getting `None` is how 598
    events came to render as nothing.
    """
    ctx = log_context or {}
    for key in ("log_count", "events_found"):
        value = ctx.get(key)
        if isinstance(value, int):
            return value
    return None


def _log_context_detail(log_context: dict[str, Any] | None) -> str:
    """One line about what log retrieval produced, for the progress view.

    Says which of the four outcomes it was rather than only a count: a run
    that found nothing and a run that could not look are different facts, and
    the panel is the place an analyst reads them during the wait.
    """
    ctx = log_context or {}
    status = str(ctx.get("status") or "unavailable")
    found = _log_event_count(ctx)
    if status in ("collected", "partial") and found is not None:
        window = "window complete" if (ctx.get("window") or {}).get("complete") else "window still open"
        return f"{found} event(s), {window}"
    if status == "empty":
        return "the window held nothing"
    if status == "skipped":
        return str(ctx.get("reason") or "skipped")
    return str(ctx.get("reason") or "the log store could not be read")
