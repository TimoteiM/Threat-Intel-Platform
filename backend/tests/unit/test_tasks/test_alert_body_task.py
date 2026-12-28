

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
