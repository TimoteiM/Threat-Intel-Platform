"""The gathering stage, triggered per alert.

Two things are asserted here that the stage itself cannot: that its progress
is legible while it runs, and that an outcome with nothing to query says so
rather than returning a clean empty record.
"""

from __future__ import annotations

import os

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
