"""The gathering stage, triggered per alert.

Two things are asserted here that the stage itself cannot: that its progress
is legible while it runs, and that an outcome with nothing to query says so
rather than returning a clean empty record.
"""

from __future__ import annotations

import os
import uuid

os.environ.setdefault("OPENAI_API_KEY", "test-key")

import pytest

from app.api.router import api_router
from app.services.context_gathering import live_registry as lr
from app.tasks import deep_investigation_task as task


# ─── the route is registered and ahead of nothing it could shadow ───


def _underlying():
    for wrapper in api_router.routes:
        inner = getattr(wrapper, "original_router", None)
        for route in getattr(inner, "routes", []):
            yield route


@pytest.mark.parametrize("method", ["POST", "GET"])
def test_the_deep_investigation_route_is_registered(method):
    """Written and never included is the failure this codebase calls a silent
    registry; the button would 404 with nothing to explain it."""
    matching = [
        r for r in _underlying()
        if r.path == "/api/alert-investigations/{run_id}/deep-investigation"
        and method in (r.methods or set())
    ]
    assert matching, f"no {method} route for the gathering stage"


# ─── the registry refuses rather than returning an empty map ───


def test_a_tenant_with_no_log_store_gets_a_reason_not_an_empty_registry():
    """An empty registry alone cannot say whether the client has no log store
    or whether nobody filled in the map — and `client-sources.yaml` is empty
    by design, so that distinction is live, not hypothetical."""
    registry, absences = lr.build("nosuchtenant", alert_time=_when())

    assert registry == {}
    assert absences, "an empty registry with no reason is absence as a value"
    reasons = " ".join(a.get("reason") or "" for a in absences).lower()
    assert "nosuchtenant" in reasons


def test_no_alert_time_is_refused_rather_than_defaulted_to_now():
    """Every template is anchored on the alert's own time. A window centred on
    `now` would return a confident answer about the wrong hours."""
    registry, absences = lr.build("c00", alert_time=None)

    assert registry == {}
    assert len(absences) == 1
    assert "no event time" in (absences[0].get("reason") or "").lower()


def test_the_edr_absence_is_declared_rather_than_silent():
    """A source that quietly answers nothing is worse than a declared gap:
    the record is read by someone deciding whether to trust a verdict."""
    _registry, absences = lr.build("nosuchtenant", alert_time=_when())
    reasons = " ".join(a.get("reason") or "" for a in absences).lower()
    assert "edr" in reasons


def _when():
    from datetime import datetime, timezone
    return datetime(2026, 12, 10, 14, 53, 40, tzinfo=timezone.utc)


# ─── progress is legible, and a broken view cannot break the record ───


def test_progress_names_the_query_running_not_just_that_one_is():
    """"Where is it now" is the question the trigger exists to answer."""
    from app.services.context_gathering import loop as gathering, mock_source as ms

    seen: list[tuple[str, object]] = []
    record = gathering.gather(
        tenant_id="t", investigation_id="i",
        alert_fields={"event_id": "10 | ThreatHunting"},
        selectors={"host": "HOST1", "user": "CORP\\jdoe"},
        registry=ms.default_registry(),
        progress=lambda phase, outcome: seen.append((phase, outcome)),
    )

    phases = [phase for phase, _ in seen]
    assert "playbook" in phases
    # A per-template phase, so the line can name the query rather than the stage.
    assert any(p.startswith("playbook:") for p in phases)
    # And one call per finished outcome, carrying the outcome itself.
    finished = [outcome for phase, outcome in seen if phase == "outcome"]
    assert len(finished) == len(record.outcomes)


def test_a_raising_progress_callback_does_not_lose_the_gathering():
    """The record is the product; progress is a view of it. A broken view must
    not destroy the thing it views."""
    from app.services.context_gathering import loop as gathering, mock_source as ms

    def boom(phase, outcome):
        raise RuntimeError("the view is broken")

    kwargs = dict(
        tenant_id="t",
        alert_fields={"event_id": "10 | ThreatHunting"},
        selectors={"host": "HOST1", "user": "CORP\\jdoe"},
        registry=ms.default_registry(),
    )
    with_hook = gathering.gather(investigation_id="a", progress=boom, **kwargs)
    without = gathering.gather(investigation_id="b", **kwargs)

    assert len(with_hook.outcomes) == len(without.outcomes)
    assert with_hook.outcomes, "the control is vacuous if nothing ran at all"


# ─── the step phrasing is for a person ───


def test_each_phase_reads_as_a_sentence_not_a_phase_id():
    assert task._phrase("playbook") == "running the playbook for this event class"
    assert task._phrase("agent") == "deciding what is still missing"
    assert task._phrase("playbook:host_logons") == "playbook query: host_logons"
    assert task._phrase("agent:user_sessions") == "follow-up query: user_sessions"


def test_the_summary_distinguishes_answered_from_asked():
    """"5 queries" cannot tell a stage that answered everything from one where
    the cluster refused every call — and roughly one search in six on this
    deployment returns HTTP 500."""
    payload = {"queries": [
        {"status": "collected"}, {"status": "collected"},
        {"status": "check_failed"},
    ]}
    summary = task._summary(payload)

    assert "3 queries asked" in summary
    assert "2 answered" in summary
    assert "1 could not be read" in summary


def test_a_clean_run_does_not_mention_failures():
    """The control: the failure clause must appear only when there are
    failures, or it is decoration rather than information."""
    summary = task._summary({"queries": [{"status": "collected"}]})

    assert "1 query asked" in summary
    assert "could not be read" not in summary


# --- handing the gathered log events to the analyst model --------------------
#
# The defect these cover: gathering answered its queries and the report still
# read "Alert body only — no log events were sent". Measured on run 10d03dc7 —
# 500 events collected, 10 selected, a 3,223-token digest built against a
# 6,000-token budget, and `sent_refs: []`. The ranking was never the
# bottleneck; `alert_log_ai_autosend` downstream of it was.


def test_the_ranking_is_read_rather_than_rerun():
    """`only_pinned=not autosend` sends pinned refs with autosend off, so the
    refs a completed ranking already chose are the on-demand door. They are in
    `result_json`; the events themselves are not, which is exactly what pinning
    needs."""
    from app.services import alert_reanalysis

    refs, why_not = alert_reanalysis.ranked_refs({
        "ai_report": {"log_selection": {
            "events_found": 500,
            "selected_refs": ["wazuh:a", "wazuh:b"],
            "sent_refs": [],
        }}
    })

    assert why_not is None
    assert refs == ["wazuh:a", "wazuh:b"]


@pytest.mark.parametrize("selection,expected", [
    (None, "no log ranking has run"),
    ({"events_found": 0, "selected_refs": []}, "returned no events"),
    ({"events_found": 500, "selected_refs": []}, "selected none of them"),
    ({"events_found": 500, "selected_refs": ["i:1"], "sent_refs": ["i:1"]},
     "already been sent"),
])
def test_each_nothing_says_which_nothing_it_is(selection, expected):
    """"No events" and "no ranking has run" lead an analyst to different next
    steps, and "already sent" is the one that must not spend another model
    call. An absence reported as a bare empty list makes all four the same."""
    from app.services import alert_reanalysis

    stored = {"ai_report": {"log_selection": selection}} if selection is not None else {}
    refs, why_not = alert_reanalysis.ranked_refs(stored)

    assert refs == []
    assert why_not is not None
    assert expected in why_not.lower()


def test_a_run_still_being_analysed_is_not_queued_again(monkeypatch):
    """A ranking is not final while the analysis that produces it is in
    flight, and queueing the run here would race it. The refusal has to name
    the reason: silence reads as "there were no events"."""
    import app.tasks.deep_investigation_task as t

    class _Run:
        status = "running"
        result_json = {"ai_report": {"log_selection": {
            "events_found": 500, "selected_refs": ["i:1"]}}}

    monkeypatch.setattr(t, "Session", _session_yielding(_Run()))
    delayed = _capture_delay(monkeypatch)

    outcome = t._send_the_log_events(uuid.uuid4())

    assert outcome["requested"] is False
    assert "still running" in outcome["reason"]
    assert delayed == [], "no analysis should have been queued"


def test_a_completed_run_pins_its_ranked_events_and_asks_again(monkeypatch):
    """The whole point: the events reach the model, for this one alert, at a
    cost the analyst chose — without touching the global autosend flag."""
    import app.tasks.deep_investigation_task as t

    class _Run:
        status = "completed"
        completed_at = "set"
        result_json = {
            "ai_report": {"report_markdown": "thin", "log_selection": {
                "events_found": 500,
                "selected_refs": ["wazuh:a", "wazuh:b"],
                "sent_refs": [],
            }},
            "deep_investigation": {"status": "completed", "queries": [{"x": 1}]},
        }

    run = _Run()
    monkeypatch.setattr(t, "Session", _session_yielding(run))
    delayed = _capture_delay(monkeypatch)

    outcome = t._send_the_log_events(uuid.uuid4())

    assert outcome["requested"] is True
    assert outcome["pinned"] == 2
    assert run.result_json["reanalysis"]["pinned_refs"] == ["wazuh:a", "wazuh:b"]
    # It says which mechanism asked: no person is signed in to a Celery task,
    # and the kept verdict records who superseded it.
    assert run.result_json["reanalysis"]["requested_by"] == "gathering stage"
    assert run.status == "queued"
    assert run.completed_at is None
    assert len(delayed) == 1
    # Staged from a payload that already holds the gathering, so the
    # re-analysis carries it instead of erasing it.
    assert run.result_json["deep_investigation"]["queries"] == [{"x": 1}]
    # And the superseded verdict is kept, which is the promise re-analysis makes.
    assert run.result_json["previous_analyses"][-1]["report_markdown"] == "thin"


def test_a_failed_handoff_does_not_fail_the_gathering(monkeypatch):
    """The queries were asked and answered. Reporting the whole stage as
    failed because the hand-off could not be staged would discard real work
    and point the reader at the wrong thing."""
    import app.tasks.deep_investigation_task as t

    def _explode(*_a, **_k):
        raise RuntimeError("database gone")

    monkeypatch.setattr(t, "Session", _explode)

    outcome = t._send_the_log_events(uuid.uuid4())

    assert outcome["requested"] is False
    assert "database gone" in outcome["reason"]


def test_the_gathering_survives_the_payload_rewrite():
    """A re-analysis replaces `result_json` wholesale. The gathering is
    written by a different task on a different clock, so nothing in the
    analysis rebuilds it — absent from the carried list it is simply deleted,
    with no error. That is how pressing Gather during an analysis lost the
    whole record."""
    from app.tasks.alert_body_task import CARRIED_THROUGH_REANALYSIS

    assert "deep_investigation" in CARRIED_THROUGH_REANALYSIS
    # The control: the list is read, not merely present. These were already
    # carried and must stay so.
    assert "previous_analyses" in CARRIED_THROUGH_REANALYSIS
    assert "alert_fields" in CARRIED_THROUGH_REANALYSIS


def _session_yielding(run):
    """A stand-in for `Session(engine)` as a context manager, holding one run."""
    class _Session:
        def __init__(self, *_a, **_k):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *_a):
            return False

        def get(self, _model, _id):
            return run

        def commit(self):
            pass

    return _Session


def _capture_delay(monkeypatch):
    """Record what was handed to Celery instead of sending it."""
    import app.tasks.alert_body_task as abt

    sent: list[str] = []
    monkeypatch.setattr(
        abt.run_alert_body_investigation_task, "delay",
        lambda run_id: sent.append(run_id),
    )
    return sent


def test_the_post_answers_in_the_same_shape_as_the_get():
    """The panel polls while `started && !finished`, the obvious reading of the
    GET contract. The POST hand-built its own reply carrying neither key, so
    the panel stopped before its first poll and rendered "not run for this
    alert" directly above the queries it was denying. Both now go through one
    shaper, and this is what says they still do."""
    from app.api import alert_investigations as api

    run_id = uuid.uuid4()
    view = api._deep_investigation_view(run_id, {
        "status": "running", "step": "playbook query: host_logons",
        "queries": [{"template": "host_logons", "status": "collected"}],
    })

    assert view["started"] is True
    assert view["finished"] is False
    assert view["run_id"] == str(run_id)
    # The predicate the panel actually evaluates.
    assert view["started"] and not view["finished"], "the panel would not poll"

    # Never triggered: both keys present and false-ish, rather than absent.
    never = api._deep_investigation_view(run_id, {})
    assert never["started"] is False
    assert never["finished"] is False
    assert never["queries"] == []

    # Finished stops the polling.
    done = api._deep_investigation_view(run_id, {"status": "completed"})
    assert done["started"] is True
    assert done["finished"] is True

    # Every key the panel reads is present in all three, so no state is
    # distinguished by a missing key.
    assert set(view) == set(never) == set(done)
