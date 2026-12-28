

# ── what a re-analysis is allowed to delete ─────────────────────────────────

def test_superseded_survives_a_re_analysis():
    """A withdrawn verdict must not come back.

    `verdict_history_service` writes `result_json["superseded"]` precisely so
    a run cannot go on asserting a conclusion someone retracted. Before this,
    a re-analysis deleted it — the run would re-assert the old verdict with no
    notice that it had been taken back, which is the exact contradiction that
    module exists to prevent.

    It was found by enumerating every key present on 19,399 production runs
    against this registry and the rebuilt set, not by reading the list: of 36
    keys in the wild it was the one that was in neither.
    """
    from app.tasks.alert_body_task import CARRIED_THROUGH_REANALYSIS

    assert "superseded" in CARRIED_THROUGH_REANALYSIS


def test_a_key_that_is_neither_rebuilt_nor_carried_is_named():
    """The registry stays hand-kept, but it stops being silent.

    The rule here is that a hand-maintained list is acceptable only where
    something fails when it is incomplete. Nothing failed: a key added
    elsewhere in the payload simply vanished at the next analysis. Now it is
    reported by name — which matters more since a closed window re-analyses on
    its own, so an undeclared key is erased across the estate on a timer
    rather than only when an analyst presses a button.
    """
    from app.tasks.alert_body_task import _dropped_keys

    previous = {"ai_report": 1, "alert_fields": 2, "superseded": 3, "sandbox_report": 4}
    payload = {"ai_report": 9}

    assert _dropped_keys(previous, payload) == ["sandbox_report"]


def test_declared_keys_are_not_reported_as_losses():
    """The control. A guard that fires on everything is read as noise and
    then ignored, which is worse than not having it."""
    from app.tasks.alert_body_task import (
        CARRIED_THROUGH_REANALYSIS, REBUILT_BY_ANALYSIS, _dropped_keys,
    )

    previous = {key: 1 for key in (*CARRIED_THROUGH_REANALYSIS, *REBUILT_BY_ANALYSIS)}
    assert _dropped_keys(previous, {}) == []


def test_a_key_the_new_payload_defines_is_not_a_loss():
    from app.tasks.alert_body_task import _dropped_keys

    assert _dropped_keys({"anything": 1}, {"anything": 2}) == []


def test_outputs_are_declared_rebuilt_rather_than_carried():
    """**The dangerous direction, stated as a test.**

    Carrying an output forward would be worse than losing it: an analysis
    whose AI call failed would keep showing the previous run's verdict as
    though it were this one's. So `ai_report` and the rest of the pipeline's
    own output belong in REBUILT_BY_ANALYSIS and must never be carried.
    """
    from app.tasks.alert_body_task import CARRIED_THROUGH_REANALYSIS, REBUILT_BY_ANALYSIS

    for output in ("ai_report", "summary", "reports", "indicator_reports",
                   "attack_assessment", "log_context"):
        assert output in REBUILT_BY_ANALYSIS
        assert output not in CARRIED_THROUGH_REANALYSIS, (
            f"{output} is an output; carrying it would present a stale verdict as current"
        )


def test_the_analysis_loop_key_is_declared_as_rebuilt():
    """The tenth silent registry, which eats a new payload key with no error.

    `_dropped_keys` warns about any key an analysis deletes that nobody
    declared. `analysis_loop` is rebuilt by every analysis, so without this
    entry a re-analysis would log it as an unexplained deletion on every run —
    the warning that is supposed to mean something would mean nothing.
    """
    from app.tasks import alert_body_task as task

    assert "analysis_loop" in task.REBUILT_BY_ANALYSIS
    previous = {"analysis_loop": {"status": "complete"}, "surprise": 1}
    payload = {"ai_report": {}}
    assert task._dropped_keys(previous, payload) == ["surprise"]


def test_the_progress_view_is_published_before_any_work_starts():
    """**The fix for "only shown after the result".**

    The task must write an `analysis_loop` skeleton onto the run immediately
    after marking it `processing`, before log retrieval. Until it did, the
    page's first polls returned a payload with no such key and the panel had
    nothing to render for the first 17 to 19 seconds of a measured run.

    Asserted on the ordering in the source, because the alternative is running
    the whole task against a database to observe a write that happens in its
    first few lines.
    """
    import inspect

    from app.tasks import alert_body_task as task

    source = inspect.getsource(task.run_alert_body_investigation_task)
    processing = source.index('status="processing"')
    publish = source.index("loop_progress(loop_state)")
    collect = source.index("_collect_log_context(")
    assert processing < publish < collect, (
        "the progress skeleton must be published after the run is marked "
        "processing and before the first slow step"
    )


def test_a_collected_window_is_read_off_the_block_the_collector_writes():
    """The count comes from the real producer, not a hand-written shape.

    The first version of this read `events_found`, which `LogContext.as_dict`
    does not emit — the key is `log_count` — so a run holding 598 retrieved
    events published "empty" to the panel. A fixture spelled the way the
    reader expects agrees with that mistake; building the block with the
    collector's own dataclass is what catches it.
    """
    from app.services.alert_log_context_service import LogContext
    from app.tasks.alert_body_task import (
        _log_context_detail,
        _log_context_stage_status,
        _log_event_count,
    )

    collected = LogContext(
        status="collected",
        logs=[{"_source": {"@timestamp": "now"}} for _ in range(12)],
        window={"complete": True},
    ).as_dict()

    assert _log_event_count(collected) == 12
    assert _log_context_stage_status(collected) == "complete"
    assert "12 event(s)" in _log_context_detail(collected)


def test_log_retrieval_reports_which_outcome_it_was():
    """Five outcomes, not a count. "Found nothing" and "could not look" are
    different facts and the panel is where an analyst reads them mid-wait."""
    from app.services.alert_log_context_service import LogContext
    from app.tasks.alert_body_task import (
        _LOG_CONTEXT_STAGE_STATUS,
        _log_context_detail,
        _log_context_stage_status,
    )

    # Every status word the collector documents must map to something, or the
    # panel calls a working step failed (or worse, a failed step complete).
    for status in ("collected", "partial", "empty", "unavailable", "skipped"):
        assert status in _LOG_CONTEXT_STAGE_STATUS, status

    assert "window still open" in _log_context_detail(
        LogContext(
            status="partial", logs=[{}, {}, {}], window={"complete": False}
        ).as_dict()
    )
    assert _log_context_detail({"status": "empty"}) == "the window held nothing"
    assert "nodes" in _log_context_detail(
        {"status": "unavailable", "reason": "no OpenSearch nodes answered"}
    )
    assert _log_context_detail(None)

    # An unrecognised word is not evidence the step worked.
    assert _log_context_stage_status({"status": "a_word_from_the_future"}) == "failed"
    assert _log_context_stage_status(None) == "failed"
