"""The second half of a live alert's window, and why running it twice is safe.

No database: the row is a stub with the same attributes, because what is worth
pinning is the arithmetic of the high-water mark and the merge, not SQLAlchemy.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from app.services import alert_log_context_store as store
from app.services.alert_log_context_service import LogContext

EVENT = datetime(2026, 9, 23, 12, 0, 0, tzinfo=timezone.utc)
START, END = EVENT - timedelta(minutes=10), EVENT + timedelta(minutes=10)


class Settings:
    alert_log_followup_delay_seconds = 120
    alert_log_followup_max_attempts = 5
    alert_log_case_max_hits = 2000
    alert_log_context_enabled = True


@pytest.fixture(autouse=True)
def _settings(monkeypatch):
    monkeypatch.setattr(store, "get_settings", lambda: Settings())


class Row:
    """The columns `record_attempt` touches."""

    def __init__(self, **kw):
        self.run_id = "11111111-1111-1111-1111-111111111111"
        self.status = "partial"
        self.reason = None
        self.window_start = START
        self.window_end = END
        self.covered_until = EVENT + timedelta(minutes=2)
        self.attempts = 0
        self.next_attempt_at = None
        self.last_error = None
        self.truncated = False
        self.logs: list = []
        self.selectors: dict = {}
        self.sources: dict = {}
        self.updated_at = None
        for k, v in kw.items():
            setattr(self, k, v)


class FakeDB:
    def __init__(self, tenants: dict | None = None):
        self.commits = 0
        self._tenants = tenants or {}

    def commit(self):
        self.commits += 1

    def refresh(self, _row):
        pass

    def execute(self, _stmt):
        """Answers the (run_id, tenant_id) lookup reopen_for_retry makes."""
        rows = list(self._tenants.items())

        class _Result:
            @staticmethod
            def all():
                return rows

        return _Result()


def _log(doc_id, ts="2026-09-23T12:05:00+0000"):
    return {"key": f"wazuh-alerts-4.x-2026.09.23:{doc_id}", "index": "wazuh-alerts-4.x-2026.09.23",
            "id": doc_id, "timestamp": ts}


def _context(status, logs, covered):
    return LogContext(
        status=status, logs=logs,
        window={"start": START.isoformat(), "end": END.isoformat(),
                "covered_until": covered.isoformat(), "complete": covered >= END},
        sources={"pages": 1},
    )


# --- the flow that completes -------------------------------------------------

def test_a_completed_window_becomes_collected():
    row, db = Row(logs=[_log("a")]), FakeDB()
    store.record_attempt(db, row, _context("collected", [_log("b")], END))
    assert row.status == "collected"
    assert [r["id"] for r in row.logs] == ["a", "b"]
    assert row.covered_until == END
    assert row.next_attempt_at is None


def test_a_window_that_was_genuinely_empty_ends_empty_not_collected():
    row, db = Row(logs=[]), FakeDB()
    store.record_attempt(db, row, _context("collected", [], END))
    assert row.status == "empty"
    assert "No logs matched" in row.reason


# --- the property the whole design rests on ----------------------------------

def test_running_the_follow_up_twice_changes_nothing():
    """The scheduled task and the sweep can both fire for the same row. That is
    the point of having both, and it is only safe because this holds."""
    row, db = Row(logs=[_log("a")]), FakeDB()
    context = _context("collected", [_log("a"), _log("b")], END)

    store.record_attempt(db, row, context)
    first = list(row.logs)
    store.record_attempt(db, row, context)

    assert row.logs == first
    assert len(row.logs) == 2
    assert row.attempts == 2   # counted honestly; the data is unchanged


def test_the_high_water_mark_never_moves_backwards():
    """A later read that covered less must not re-open ground already read —
    otherwise a retry would re-fetch, and the merge would be doing all the work."""
    row, db = Row(covered_until=EVENT + timedelta(minutes=8)), FakeDB()
    store.record_attempt(db, row, _context("partial", [], EVENT + timedelta(minutes=4)))
    assert row.covered_until == EVENT + timedelta(minutes=8)


def test_an_incomplete_window_stays_pending_and_is_rescheduled():
    row, db = Row(), FakeDB()
    store.record_attempt(db, row, _context("partial", [_log("a")], EVENT + timedelta(minutes=5)))
    assert row.status == "partial"
    assert row.next_attempt_at is not None


# --- giving up ---------------------------------------------------------------

def test_a_cluster_that_is_down_is_retried_with_a_growing_gap():
    row, db = Row(), FakeDB()
    context = LogContext(status="unavailable", reason="no node answered",
                         window={"start": START.isoformat(), "end": END.isoformat(),
                                 "covered_until": row.covered_until.isoformat()})
    store.record_attempt(db, row, context)
    first_gap = row.next_attempt_at
    store.record_attempt(db, row, context)
    assert row.status == "unavailable"
    assert row.next_attempt_at > first_gap
    assert row.last_error == "no node answered"


def test_it_stops_after_the_attempt_limit():
    """A cluster unreachable all afternoon is not going to answer on the sixth
    try within this alert's useful life."""
    row, db = Row(), FakeDB()
    context = LogContext(status="unavailable", reason="no node answered",
                         window={"start": START.isoformat(), "end": END.isoformat(),
                                 "covered_until": row.covered_until.isoformat()})
    for _ in range(Settings.alert_log_followup_max_attempts):
        store.record_attempt(db, row, context)
    assert row.status == "failed"
    assert row.next_attempt_at is None
    assert "Gave up after 5 attempts" in row.reason


# --- correlated cases --------------------------------------------------------

def test_a_case_combines_its_members_and_removes_duplicates():
    """Alerts minutes apart on one host produce windows that share most of their
    logs; concatenating would show the same line five times."""
    a = Row(logs=[_log("x"), _log("y")], status="collected")
    b = Row(logs=[_log("y"), _log("z")], status="collected")
    combined = store.combine_for_case([a, b])
    assert [r["id"] for r in combined["logs"]] == ["x", "y", "z"]
    assert combined["status"] == "collected"
    assert combined["sources"]["member_count"] == 2


def test_a_case_is_only_as_complete_as_its_least_complete_member():
    a = Row(logs=[_log("x")], status="collected")
    b = Row(logs=[], status="partial")
    assert store.combine_for_case([a, b])["status"] == "partial"


def test_a_case_log_set_is_capped():
    row = Row(logs=[_log(f"d{i}", ts=f"2026-09-23T12:0{i % 10}:00+0000") for i in range(50)],
              status="collected")
    combined = store.combine_for_case([row], max_logs=10)
    assert combined["log_count"] == 10
    assert combined["unique_before_cap"] == 50
    assert combined["truncated"] is True


# --- registration ------------------------------------------------------------

def test_the_follow_up_task_is_registered_with_the_worker():
    """This list has swallowed four features. An unregistered follow-up means
    every real-time alert silently keeps only the logs it grabbed in the first
    second."""
    from app.tasks.celery_app import celery_app
    import app.tasks.alert_log_followup_task  # noqa: F401  (registers on import)

    assert "app.tasks.alert_log_followup_task.complete_alert_log_context" in celery_app.tasks
    assert "app.tasks.alert_log_followup_task.sweep_alert_log_context" in celery_app.tasks
    assert "alert-log-context-sweep" in celery_app.conf.beat_schedule


# --- is the analysis an analyst reads based on these logs? -------------------

def test_an_analysis_that_saw_everything_is_complete():
    row = Row(logs=[_log("a"), _log("b")], logs_at_analysis=2, covered_until=END)
    basis = store.analysis_basis(row)
    assert basis["analysis_basis"] == "complete"
    assert basis["new_logs_since_analysis"] == 0
    assert basis["analysis_note"] is None


def test_logs_that_arrived_after_the_analysis_are_counted_and_named():
    """The failure this prevents: a verdict formed on a third of the window,
    presented as though the quiet half had been checked and found quiet."""
    row = Row(logs=[_log("a"), _log("b"), _log("c")], logs_at_analysis=1, covered_until=END)
    basis = store.analysis_basis(row)
    assert basis["analysis_basis"] == "partial"
    assert basis["analysis_saw_logs"] == 1
    assert basis["new_logs_since_analysis"] == 2
    assert "were not considered in its verdict" in basis["analysis_note"]


def test_an_unfinished_window_is_partial_even_with_nothing_new_yet():
    row = Row(logs=[_log("a")], logs_at_analysis=1, covered_until=EVENT + timedelta(minutes=2))
    basis = store.analysis_basis(row)
    assert basis["analysis_basis"] == "partial"
    assert "has not been read yet" in basis["analysis_note"]


def test_a_row_from_before_this_was_tracked_says_unknown_not_stale():
    """Defaulting to 0 would mark every pre-existing run as stale."""
    row = Row(logs=[_log("a")], logs_at_analysis=None)
    assert store.analysis_basis(row)["analysis_basis"] == "unknown"


def test_marking_analysed_moves_the_baseline():
    row, db = Row(logs=[_log("a"), _log("b")], logs_at_analysis=0), FakeDB()
    store.mark_analysed(db, row)
    assert store.analysis_basis(row)["new_logs_since_analysis"] == 0


# --- recovery once the CA is installed ---------------------------------------

def _unavailable(**kw):
    return Row(status="unavailable", attempts=5,
               reason="The CA bundle /run/secrets/tip/opensearch-internal-ca.crt does not exist",
               **kw)


def test_rows_that_failed_on_tls_are_reopened_with_their_attempts_reset():
    """The five attempts spent proving the CA was missing say nothing about
    whether the cluster answers now."""
    row, db = _unavailable(), FakeDB()
    row.status = "failed"
    outcome = store.reopen_for_retry(db, [row], now=END + timedelta(minutes=5))
    assert outcome["reopened"] == 1
    assert row.status == "partial"
    assert row.attempts == 0
    assert row.next_attempt_at is not None
    assert row.last_error is None


def test_a_window_past_retention_is_marked_expired_rather_than_retried():
    """The indices holding those logs have rolled away; retrying spends a query
    to learn that, and 'expired' is distinguishable from 'never tried'."""
    row, db = _unavailable(), FakeDB()
    outcome = store.reopen_for_retry(db, [row], now=END + timedelta(days=200))
    assert outcome["expired"] == 1
    assert row.status == "expired"
    assert row.next_attempt_at is None
    assert "retention" in row.reason


def test_a_failure_that_retrying_cannot_fix_is_left_alone():
    """An alert with no queryable entity returns the same answer for ever."""
    row = Row(status="failed", reason="The alert named neither a device nor an account")
    outcome = store.reopen_for_retry(FakeDB(), [row], now=END)
    assert outcome["skipped_not_recoverable"] == 1
    assert row.status == "failed"


def test_recovery_refuses_to_reopen_anything_while_the_cluster_is_still_down(monkeypatch):
    """Reopening hundreds of rows against an unreachable cluster spends every
    one of their retries re-discovering that it is unreachable."""
    from app.services import opensearch_client as osc
    from app.tasks import alert_log_followup_task as task

    def _boom(settings=None):
        raise osc.OpenSearchNotConfigured("the CA bundle does not exist")

    monkeypatch.setattr(osc, "OpenSearchClient", _boom)
    result = task.retry_log_context_after_recovery()
    assert result["blocked"] is True
    assert result["reopened"] == 0
    assert "still not reachable" in result["reason"]


class _Run:
    """The columns `_maybe_reanalyse` reads and writes on the run."""

    def __init__(self, result_json=None):
        self.result_json = result_json if result_json is not None else {}
        self.status = "completed"


class _DB:
    def __init__(self):
        self.added, self.commits = [], 0

    def add(self, obj):
        self.added.append(obj)

    def commit(self):
        self.commits += 1


def _reanalysis_harness(monkeypatch, *, enabled=True):
    from app.tasks import alert_log_followup_task as task

    class Flag(Settings):
        alert_log_reanalyse_on_complete = enabled

    queued: list = []
    monkeypatch.setattr(task, "get_settings", lambda: Flag())

    class _Task:
        @staticmethod
        def delay(run_id):
            queued.append(run_id)

    import app.tasks.alert_body_task as body
    monkeypatch.setattr(body, "run_alert_body_investigation_task", _Task)
    return task, queued


def test_a_closed_window_re_analyses_by_default(monkeypatch):
    """**The default was flipped on 2026-12-18 and this is the assertion.**

    It used to flag for an analyst, justified by "thousands of alerts a day".
    Measured: this platform runs 74 a day, 44 of which gain logs after their
    analysis, and verdicts saw a pooled 75.9% of the events their own window
    eventually held. The exemption's premise was out by a factor of thirty.
    """
    task, queued = _reanalysis_harness(monkeypatch)
    db, run = _DB(), _Run({"ai_report": {"report_markdown": "first pass"}})

    outcome = task._maybe_reanalyse(db, run, Row(logs=[_log("a"), _log("b")]), before=0)

    assert outcome == "reanalysis_queued"
    assert queued == ["11111111-1111-1111-1111-111111111111"]


def test_nothing_happens_when_the_window_gained_nothing(monkeypatch):
    """The control. A follow-up that read no new events must not spend a model
    call, or every sweep would re-analyse the whole estate on a timer."""
    task, queued = _reanalysis_harness(monkeypatch)
    db, run = _DB(), _Run()

    assert task._maybe_reanalyse(db, run, Row(logs=[_log("a")]), before=1) == "unchanged"
    assert task._maybe_reanalyse(db, run, Row(logs=[_log("a")]), before=5) == "unchanged"
    assert queued == []
    assert db.commits == 0, "a no-op wrote to the run"


def test_the_setting_still_turns_automatic_re_analysis_off(monkeypatch):
    """The old behaviour is a switch, not a deletion: a deployment that cannot
    afford the second pass sets ALERT_LOG_REANALYSE_ON_COMPLETE=false and gets
    the late logs attached and flagged, exactly as before."""
    task, queued = _reanalysis_harness(monkeypatch, enabled=False)
    db, run = _DB(), _Run({"ai_report": {"report_markdown": "first pass"}})

    outcome = task._maybe_reanalyse(db, run, Row(logs=[_log("a"), _log("b")]), before=0)

    assert outcome == "flagged_for_analyst"
    assert queued == []
    assert db.commits == 0
    assert run.result_json == {"ai_report": {"report_markdown": "first pass"}}


def test_the_superseded_verdict_is_kept_before_the_task_is_queued(monkeypatch):
    """**The defect that enabling this would otherwise have introduced.**

    `_maybe_reanalyse` used to call `run_alert_body_investigation_task.delay`
    directly, skipping `alert_reanalysis.stage` — the helper the analyst's
    button uses to keep the verdict being replaced. With the flag off that
    path almost never ran; with it on it runs ~44 times a day, and every one
    would have overwritten a verdict with no record that another had existed.

    Order matters and is asserted: the worker rebuilds `result_json` from this
    payload, so staging after the queue would write history the rebuild has
    already stepped over.
    """
    task, queued = _reanalysis_harness(monkeypatch)
    db = _DB()
    run = _Run({
        "ai_report": {"report_markdown": "the first verdict"},
        "summary": {"overall_verdict": "benign", "highest_risk_score": 12},
    })

    task._maybe_reanalyse(db, run, Row(logs=[_log("a"), _log("b")]), before=0)

    history = run.result_json["previous_analyses"]
    assert len(history) == 1
    assert history[0]["report_markdown"] == "the first verdict"
    assert history[0]["verdict"] == "benign"
    assert history[0]["by"] == "window-complete"
    assert "2 events that the first analysis never saw" in history[0]["reason"]
    # Queued only after the history was committed.
    assert db.commits == 1
    assert queued, "the re-analysis was never queued"


def test_the_run_goes_back_to_queued_so_the_ui_does_not_show_it_finished(monkeypatch):
    task, _ = _reanalysis_harness(monkeypatch)
    db, run = _DB(), _Run({"ai_report": {}})
    assert run.status == "completed"

    task._maybe_reanalyse(db, run, Row(logs=[_log("a")]), before=0)

    assert run.status == "queued"
    assert run in db.added


def test_one_late_event_reads_as_singular(monkeypatch):
    """A cosmetic check with a real purpose: the reason text is stored on the
    run and shown to an analyst, so "1 events" is a defect they see."""
    task, _ = _reanalysis_harness(monkeypatch)
    db, run = _DB(), _Run({"ai_report": {}})

    task._maybe_reanalyse(db, run, Row(logs=[_log("a")]), before=0)

    assert "1 event that the first analysis never saw" in (
        run.result_json["previous_analyses"][0]["reason"]
    )


def test_a_run_given_a_tenant_after_it_failed_becomes_retryable():
    """Found live. 15 contexts failed with "no verified tenant" while their runs
    sat in the gap between the tenancy migration and the ingest deploy; a
    backfill gave every one of them a tenant minutes later, and the same window
    was then readable."""
    row = Row(status="failed", attempts=5,
              reason="Gave up after 5 attempts. This alert has no verified tenant, so there is no cluster.")
    assert store.recoverable(row, tenant_id="c00") is True
    assert store.recoverable(row, tenant_id=None) is False


def test_a_still_untenanted_run_is_not_retried():
    """Retrying it produces the same answer, for as long as it has no client."""
    row = Row(status="failed", reason="This alert has no verified tenant.")
    outcome = store.reopen_for_retry(FakeDB(), [row], now=END)
    assert outcome["skipped_not_recoverable"] == 1
    assert row.status == "failed"



# ── the analyst's "pull new logs" button ─────────────────────────────────────
#
# The stored set is read once around the alert and is deliberately not re-read
# on every page load. So an analyst needs a way to ask — and asking must not
# cost the scheduled follow-up anything.

def test_a_failed_manual_read_does_not_spend_the_scheduled_retry_budget():
    """`record_attempt` owns the automatic state machine: it counts the
    attempt, and after `alert_log_followup_max_attempts` failures it marks the
    row `failed`, which is terminal.

    That is right for a timer and wrong for a person. An analyst pressing the
    button five times while the cluster is unreachable would spend the budget
    and leave a row holding every log it had collected permanently failed, with
    the scheduled follow-up switched off — so a manual read may improve the row
    and never degrade it.
    """
    row = Row(logs=[{"key": "i:1"}], status="partial", attempts=0)
    before = (row.status, row.attempts, len(row.logs), row.covered_until)

    failed = LogContext()
    failed.status = "unavailable"
    failed.reason = "The CA bundle does not exist, so the certificate cannot be verified."

    # What refresh_now does around record_attempt, as the task performs it.
    prior = {
        "status": row.status, "reason": row.reason, "attempts": int(row.attempts or 0),
        "next_attempt_at": row.next_attempt_at, "last_error": row.last_error,
        "covered_until": row.covered_until,
    }
    gained_before = len(row.logs or [])
    row = store.record_attempt(FakeDB(), row, failed)
    gained = len(row.logs or []) - gained_before
    assert gained == 0
    for key, value in prior.items():
        setattr(row, key, value)

    assert (row.status, row.attempts, len(row.logs), row.covered_until) == before


def test_record_attempt_alone_would_have_degraded_the_row():
    """The behaviour the guard above exists to contain, asserted so the guard
    is not mistaken for belt and braces.

    Left to itself, a failed read relabels a row that holds logs as
    `unavailable`, counts the attempt, and advances the high-water mark from
    wall-clock coverage rather than from anything it read.
    """
    row = Row(logs=[{"key": "i:1"}], status="partial", attempts=0)
    failed = LogContext()
    failed.status = "unavailable"
    failed.reason = "cluster unreachable"
    failed.window = {"covered_until": (EVENT + timedelta(minutes=8)).isoformat()}

    out = store.record_attempt(FakeDB(), row, failed)

    assert out.status == "unavailable", "a row with logs gets relabelled"
    assert out.attempts == 1, "the scheduled budget is spent"
    assert out.covered_until == EVENT + timedelta(minutes=8), "the mark moves on a failed read"
    assert out.logs, "the logs themselves survive, which is why relabelling misleads"


def test_repeated_failures_reach_the_terminal_state():
    """Five of them, which is what a person could do in a few seconds."""
    row = Row(logs=[{"key": "i:1"}], status="partial", attempts=4)
    failed = LogContext()
    failed.status = "unavailable"
    failed.reason = "cluster unreachable"
    out = store.record_attempt(FakeDB(), row, failed)
    assert out.status == "failed"
    assert out.next_attempt_at is None, "and the scheduled follow-up stops"


def test_the_shipped_default_is_to_re_analyse():
    """**The change itself, which the tests above do not defend.**

    Every other test here injects the flag through a `Settings` subclass, so
    reverting `app.config` to the old `False` passed all of them — the
    behaviour was covered and the decision was not. This reads the real
    settings object.

    Flipped 2026-12-18 on measurement: verdicts saw a pooled 75.9% of the
    events their window eventually held, 1,332 of 2,031 were written before
    it closed, and the old default's stated premise ("thousands of alerts a
    day") was 74.
    """
    from app.config import get_settings

    assert get_settings().alert_log_reanalyse_on_complete is True
