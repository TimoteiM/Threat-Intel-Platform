"""The analysis loop.

Every test here drives the real `run_loop` through its two seams — the model
call and the SIEM test — rather than patching anything inside it. The seams are
arguments for that reason: a loop that builds its own network clients is a loop
whose tests patch the thing under test and agree with its mistakes.

The cases that matter most are the ones about *not knowing*: a test that could
not be run, a role with no source behind it, and a round that could only
imagine one kind of explanation. Those are the paths where this platform has
historically turned an absence into a value.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone

from app.services import alert_analysis_loop as loop

ALERT = "Registry value deleted. TargetObject: HKLM\\SOFTWARE\\AMSI\\Providers\\{GUID}"
WHEN = datetime(2026, 12, 18, 12, 0, tzinfo=timezone.utc)


def _hypotheses(*, stances=("benign", "malicious"), tests=True):
    out = []
    for i, stance in enumerate(stances, start=1):
        entry = {"stance": stance, "statement": f"explanation {i}"}
        if tests:
            entry["tests"] = [{
                "role": "siem",
                "question": f"did anything else write that key ({i})?",
                "event_ids": [12, 13],
                "field": "data.win.eventdata.targetObject",
                "value": "HKLM\\SOFTWARE\\AMSI\\Providers",
            }]
        out.append(entry)
    return {"hypotheses": out}


def _verdict(**over):
    base = {
        "scores": [{"hypothesis": "H1", "score": "supported", "because": "the test"}],
        "verdict": "benign",
        "confidence": "medium",
        "reasoning": "because",
        "gaps": ["one gap"],
        "another_round": False,
        "next_test": None,
    }
    base.update(over)
    return base


def _model(*answers):
    """A model that returns the given objects in order, as (parsed, raw)."""
    seq = list(answers)

    def call(_system, _user):
        value = seq.pop(0) if seq else None
        return value, json.dumps(value) if value is not None else ""

    return call


def _siem(matched=3, complete=True, available=True, reason=None):
    def run(**_kwargs):
        if not available:
            return {"available": False, "reason": reason}
        return {
            "available": True,
            "matched": matched,
            "complete": complete,
            "summary": f"{matched} events",
        }

    return run


def _run(model, siem=None, **over):
    kwargs = dict(
        alert_body=ALERT,
        alert_digest="",
        tenant_id="c00",
        entity_host="EXP-4CHWTG3",
        alert_time=WHEN,
        call_model=model,
        run_siem_test=siem or _siem(),
    )
    kwargs.update(over)
    return loop.run_loop(**kwargs)


class TestTheHappyPath:
    def test_one_round_runs_every_stage_and_reaches_a_verdict(self):
        state = _run(_model(_hypotheses(), _verdict()))
        assert state["status"] == "complete"
        assert state["verdict"] == "benign"
        assert len(state["rounds"]) == 1
        stages = {s["key"]: s for s in state["rounds"][0]["stages"]}
        assert [s["key"] for s in state["rounds"][0]["stages"]] == [
            "hypotheses", "enrichment", "testing", "playbook", "verdict"
        ]
        assert stages["hypotheses"]["status"] == "complete"
        assert stages["verdict"]["verdict"] == "benign"
        assert state["model_calls"] == 2, "two calls per round: hypotheses, verdict"

    def test_each_stage_is_emitted_as_it_completes(self):
        """**What makes the wait watchable.**

        The callback must see the state grow, not once at the end. Asserted on
        the number of distinct snapshots and on a snapshot existing in which
        testing is running and verdict has not started — that intermediate
        state is the thing the UI renders.
        """
        seen = []

        def on_progress(state):
            seen.append(json.loads(json.dumps(state)))

        _run(_model(_hypotheses(), _verdict()), on_progress=on_progress)

        assert len(seen) > 6, "progress is emitted per stage, not once at the end"
        mid = [
            s for s in seen
            if s["rounds"]
            and any(
                st["key"] == "testing" and st["status"] == "running"
                for st in s["rounds"][0]["stages"]
            )
            and any(
                st["key"] == "verdict" and st["status"] == "pending"
                for st in s["rounds"][0]["stages"]
            )
        ]
        assert mid, "no snapshot showed testing in flight with the verdict pending"

    def test_a_progress_callback_that_raises_does_not_fail_the_run(self):
        """Progress is a view. A broken view must not cost a verdict."""

        def explode(_state):
            raise RuntimeError("the UI exploded")

        state = _run(_model(_hypotheses(), _verdict()), on_progress=explode)
        assert state["status"] == "complete"
        assert state["verdict"] == "benign"


class TestCompetingExplanations:
    def test_a_single_stance_round_is_recorded_as_a_gap_not_corrected(self):
        """**The defect this loop exists to catch, caught on itself.**

        Six recorded defects share one shape: two states of the world produce
        the same observation and the verdict picks one. A round that proposed
        only benign explanations has done exactly that, and quietly inventing
        a malicious one to balance it would hide the fact that the model never
        considered it.
        """
        state = _run(_model(_hypotheses(stances=("benign", "benign")), _verdict()))
        stage = state["rounds"][0]["stages"][0]
        assert stage["status"] == "complete"
        assert stage["single_stance"] == "benign"
        assert any("no competing account" in g for g in state["gaps"])

    def test_both_stances_present_records_no_such_gap(self):
        """The control. Without it, a gap that fires on every alert would read
        exactly like one that fires on the right ones."""
        state = _run(_model(_hypotheses(), _verdict()))
        assert state["rounds"][0]["stages"][0].get("single_stance") is None
        assert not any("no competing account" in g for g in state["gaps"])

    def test_a_hypothesis_with_an_unknown_stance_is_dropped(self):
        parsed = {"hypotheses": [
            {"stance": "benign", "statement": "ok", "tests": []},
            {"stance": "probably fine", "statement": "coerced?", "tests": []},
        ]}
        state = _run(_model(parsed, _verdict()))
        kept = state["rounds"][0]["stages"][0]["hypotheses"]
        assert [h["statement"] for h in kept] == ["ok"]


class TestNotKnowing:
    def test_an_assets_test_is_unanswerable_and_names_the_store(self):
        """**An absence has a scope.**

        There is no asset inventory on this deployment. "No evidence that
        CSFalconService.exe is authorised" must not be reachable by never
        having looked, so the test records what was searched: nothing, and
        why.
        """
        parsed = {"hypotheses": [
            {"stance": "benign", "statement": "authorised",
             "tests": [{"role": "assets", "question": "is it authorised?"}]},
            {"stance": "malicious", "statement": "not authorised", "tests": []},
        ]}
        state = _run(_model(parsed, _verdict()))
        test = state["rounds"][0]["stages"][2]["tests"][0]
        assert test["status"] == "unanswerable"
        assert "asset inventory" in test["reason"]
        assert "not configured" in test["searched"]
        assert state["tests_unanswerable"] == 1
        assert state["tests_run"] == 0

    def test_a_test_naming_a_placeholder_token_is_refused(self):
        """A token that reached the model is a hostname we withheld on
        purpose. Querying for the literal string would find nothing and that
        nothing would read as evidence."""
        parsed = {"hypotheses": [
            {"stance": "benign", "statement": "s",
             "tests": [{"role": "siem", "question": "q",
                        "field": "host", "value": "[HOST_aebb080af198_16]"}]},
            {"stance": "malicious", "statement": "m", "tests": []},
        ]}
        state = _run(_model(parsed, _verdict()))
        test = state["rounds"][0]["stages"][2]["tests"][0]
        assert test["status"] == "unanswerable"
        assert "placeholder token" in test["reason"]

    def test_a_run_with_no_tenant_refuses_to_search(self):
        """An unpinned query against the one cluster this platform reads would
        return C00's logs under someone else's alert."""
        state = _run(_model(_hypotheses(), _verdict()), tenant_id=None)
        test = state["rounds"][0]["stages"][2]["tests"][0]
        assert test["status"] == "unanswerable"
        assert "unpinned" in test["reason"]

    def test_an_unavailable_log_store_is_not_a_finding(self):
        state = _run(
            _model(_hypotheses(), _verdict()),
            siem=_siem(available=False, reason="all three nodes returned HTTP 500"),
        )
        test = state["rounds"][0]["stages"][2]["tests"][0]
        assert test["status"] == "unanswerable"
        assert "500" in test["reason"]
        assert test["searched"] == loop.ROLE_SOURCES["siem"]

    def test_a_siem_test_that_raises_is_recorded_not_propagated(self):
        def boom(**_k):
            raise ConnectionError("refused")

        state = _run(_model(_hypotheses(), _verdict()), siem=boom)
        assert state["status"] == "complete"
        test = state["rounds"][0]["stages"][2]["tests"][0]
        assert test["status"] == "unanswerable"
        assert "ConnectionError" in test["reason"]

    def test_the_verdict_prompt_says_which_tests_were_not_answered(self):
        """The model cannot treat a gap as a negative result if it is told
        which tests never ran and what was searched."""
        captured = {}

        def call(system, user):
            if "closing out" in system:
                captured["user"] = user
                return _verdict(), "{}"
            return _hypotheses(), "{}"

        _run(call, siem=_siem(available=False, reason="cluster down"))
        assert "NOT ANSWERED" in captured["user"]
        assert "is not evidence of absence" in captured["user"]


class TestRounds:
    def test_a_second_round_runs_when_a_named_test_is_asked_for(self):
        state = _run(_model(
            _hypotheses(),
            _verdict(another_round=True, next_test="check the parent process"),
            _hypotheses(),
            _verdict(),
        ))
        assert len(state["rounds"]) == 2
        assert state["model_calls"] == 4

    def test_another_round_without_a_named_test_is_refused(self):
        """"More analysis would help" is not a reason, and it costs two model
        calls on every alert that says it."""
        state = _run(_model(
            _hypotheses(), _verdict(another_round=True, next_test=None),
        ))
        assert len(state["rounds"]) == 1
        verdict = state["rounds"][0]["stages"][4]
        assert verdict["another_round"] is False
        assert "without naming a test" in verdict["round_refused"]

    def test_max_rounds_is_honoured_even_when_the_model_keeps_asking(self):
        state = _run(
            _model(
                _hypotheses(), _verdict(another_round=True, next_test="t"),
                _hypotheses(), _verdict(another_round=True, next_test="t"),
                _hypotheses(), _verdict(another_round=True, next_test="t"),
            ),
            max_rounds=2,
        )
        assert len(state["rounds"]) == 2


class TestFailureIsNotAVerdict:
    def test_unparseable_hypotheses_fail_the_stage_and_skip_the_verdict(self):
        state = _run(_model(None, None))
        stages = {s["key"]: s for s in state["rounds"][0]["stages"]}
        assert stages["hypotheses"]["status"] == "failed"
        assert stages["verdict"]["status"] == "skipped"
        assert state["verdict"] is None, (
            "no hypotheses must not produce a verdict of its own"
        )

    def test_an_unparseable_verdict_leaves_the_run_without_one(self):
        state = _run(_model(_hypotheses(), "not json at all"))
        verdict = state["rounds"][0]["stages"][4]
        assert verdict["status"] == "failed"
        assert state["verdict"] is None

    def test_an_unknown_verdict_word_becomes_inconclusive(self):
        state = _run(_model(_hypotheses(), _verdict(verdict="probably fine")))
        assert state["verdict"] == "inconclusive"

    def test_a_model_that_raises_fails_the_loop_without_raising(self):
        def boom(_s, _u):
            raise RuntimeError("provider down")

        state = _run(boom)
        assert state["status"] == "failed"
        assert "provider down" in state["error"]
        assert state["verdict"] is None


class TestTheOutboundBoundary:
    """The loop composes its own prompts, so it is a new way out of this
    process. These are the tests that say it is not a hole in the one
    guarantee this platform makes about identifiers."""

    def test_every_prompt_goes_through_protect(self):
        """Both stages, not just the first.

        Wrapping the caller once in `run_loop` is what makes this true for a
        stage added later; asserting it per stage is what would catch someone
        unwrapping it.
        """
        seen = []

        def protect(text):
            seen.append(text)
            return text.replace("EXP-4CHWTG3", "[HOST_abc123_1]")

        sent = []

        def call(system, user):
            sent.append(user)
            return (_hypotheses() if "competing" in system else _verdict()), "{}"

        _run(call, protect=protect, alert_body="host EXP-4CHWTG3 did a thing")

        assert len(seen) == 2, "one protect call per model call"
        assert len(sent) == 2
        assert all("EXP-4CHWTG3" not in text for text in sent), (
            "a raw hostname reached the provider"
        )
        assert any("[HOST_abc123_1]" in text for text in sent)

    def test_the_hypothesis_prompt_carries_the_alert_body(self):
        """The control for the test above: if the body never reached the
        prompt, 'no hostname in the prompt' would pass for the wrong reason."""
        sent = []

        def call(system, user):
            sent.append(user)
            return (_hypotheses() if "competing" in system else _verdict()), "{}"

        _run(call, alert_body="host EXP-4CHWTG3 did a thing")
        assert "EXP-4CHWTG3" in sent[0], (
            "unprotected here only because this test passes no protect"
        )

    def test_the_default_protect_is_identity_and_production_never_uses_it(self):
        """`run_loop`'s default must not be mistaken for a production default.

        The pipeline always passes the run's own boundary; this asserts the
        call site does, so the permissive default stays a test affordance.
        """
        import inspect

        from app.services import alert_body_investigation_service as svc

        source = inspect.getsource(svc)
        call = source[source.index("loop_service.run_loop("):]
        call = call[: call.index("\n        )")]
        assert "protect=" in call
        assert "protect_outbound" in call
        assert "boundary=log_boundary" in call


class TestTheHostComesFromTheRun:
    """**The defect the first live run found.**

    The loop read the host from `log_context`, which carries `entity_host`
    only when log collection resolved one. On the AMSI run the run's own
    column held `EXP-4CHWTG3` and the log context held `None`, so every log
    test was refused for want of a host the platform already had — an honest
    refusal built on the wrong layer, which is worse than a loud failure
    because it reads as diligence.
    """

    def test_a_host_makes_log_tests_runnable(self):
        state = _run(_model(_hypotheses(), _verdict()), entity_host="EXP-4CHWTG3")
        test = state["rounds"][0]["stages"][2]["tests"][0]
        assert test["status"] == "answered"
        assert state["tests_run"] >= 1

    def test_no_host_anywhere_refuses_rather_than_searching_the_estate(self):
        """The control, and the reason the refusal exists: a log query with no
        host is ten minutes of the whole estate."""
        state = _run(_model(_hypotheses(), _verdict()), entity_host=None)
        test = state["rounds"][0]["stages"][2]["tests"][0]
        assert test["status"] == "unanswerable"
        assert "no host" in test["reason"]

    def test_the_pipeline_prefers_the_run_column_over_the_log_context(self):
        import inspect

        from app.services import alert_body_investigation_service as svc

        source = inspect.getsource(svc)
        call = source[source.index("loop_service.run_loop("):]
        call = call[: call.index("\n        )")]
        assert 'entity_host=entity_host or (log_context or {}).get("entity_host")' in call, (
            "the run's own column must be tried before the log context"
        )


class TestTheWindowMustBeTheAlertsOwn:
    """**A zero from the wrong window is not a zero.**

    With no alert time the loop used to search `now ± 60 minutes`. On a
    2026-11-26 alert re-run on 2026-12-28 that is a window the alert has
    nothing to do with, and every test came back "0 events" — which the model
    then had to reason about as though it were a result. It is the same
    mistake as counting a failed query as an empty one, one layer up.
    """

    def test_no_alert_time_refuses_the_search(self):
        state = _run(_model(_hypotheses(), _verdict()), alert_time=None)
        test = state["rounds"][0]["stages"][2]["tests"][0]
        assert test["status"] == "unanswerable"
        assert "no event time" in test["reason"]
        assert "no window" in test["reason"]

    def test_the_window_is_centred_on_the_alert_not_on_now(self):
        seen = {}

        def siem(**kwargs):
            seen.update(kwargs)
            return {"available": True, "matched": 1, "complete": True, "summary": "1"}

        _run(_model(_hypotheses(), _verdict()), siem=siem, alert_time=WHEN)
        assert seen["start"] < WHEN < seen["end"]
        assert (WHEN - seen["start"]).total_seconds() == loop.TEST_WINDOW_MINUTES * 60
        assert (seen["end"] - WHEN).total_seconds() == loop.TEST_WINDOW_MINUTES * 60

    def test_the_pipeline_prefers_the_run_column_for_the_time_too(self):
        """Behaviour, not source text. The previous version asserted the exact
        line, so it failed when the anchor fix wrapped it — blocking a
        refactor rather than catching a defect."""
        from app.services import alert_body_investigation_service as svc

        column = datetime(2026, 9, 23, 12, 0, tzinfo=timezone.utc)
        context = {"alert_time": "2026-09-23T03:00:00+00:00"}

        assert svc._loop_window_anchor("", event_time=column, log_context=context) == column
        # And the context is the fallback, not dead weight.
        assert svc._loop_window_anchor(
            "", event_time=None, log_context=context
        ) == datetime(2026, 9, 23, 3, 0, tzinfo=timezone.utc)

    def test_the_pipeline_anchors_on_the_stamp_the_store_is_indexed_by(self):
        """**What this window search was getting wrong.** The run column holds
        the host's clock. On a skewed agent that is not where the events are:
        alert EXP-97VD864 had Sysmon at 06:30Z and the manager at 08:40Z, and
        all five tests searched the empty hour."""
        from app.services import alert_body_investigation_service as svc

        body = (
            "Time: 2026-12-29T10:41:05.474+0200 | 2026-12-29T08:40:11.103Z UTC\n"
            "data.win.system.systemTime: 2026-12-29T06:30:26.9017692Z\n"
        )
        anchored = svc._loop_window_anchor(
            body,
            event_time=datetime(2026, 12, 29, 6, 30, 26, tzinfo=timezone.utc),
            log_context=None,
        )
        assert anchored is not None and anchored.astimezone(timezone.utc).hour == 8

    def test_an_alert_with_no_time_anywhere_still_refuses(self):
        """The refusal above is what makes a zero meaningful; it must survive
        the anchor landing on top of it."""
        from app.services import alert_body_investigation_service as svc

        assert svc._loop_window_anchor("no stamps", event_time=None, log_context=None) is None


class TestATestMustReturnEvidence:
    """**The defect the first live run on a real alert exposed.**

    The SIEM test returned only `coverage.describe()` — "2 event(s) read of
    3136 that match". The verdict model then scored every hypothesis
    `untested` and said so plainly: "the SIEM event counts show that records
    were available, but they do not establish what those records say." It was
    right, and the loop had marked those tests `answered`. A count is not an
    answer to "was the key recreated".
    """

    def test_a_hit_is_rendered_with_the_fields_that_matter(self):
        hit = {
            "_source": {
                "@timestamp": "2026-12-18T15:02:39.341Z",
                "rule": {"description": "Sysmon Event 13 - Registry value set."},
                "data": {"win": {
                    "system": {"eventID": "13"},
                    "eventdata": {
                        "image": "C:\\Program Files\\CrowdStrike\\CSFalconService.exe",
                        "targetObject": "HKLM\\SOFTWARE\\AMSI\\Providers\\{GUID}",
                    },
                }},
            }
        }
        line = loop._summarise_hit(hit)
        assert "Registry value set" in line
        assert "eventID=13" in line
        assert "CSFalconService.exe" in line
        assert "targetObject=HKLM" in line

    def test_a_hit_with_none_of_the_fields_is_dropped_not_rendered_empty(self):
        assert loop._summarise_hit({"_source": {"unrelated": "x"}}) == ""

    def test_a_flat_source_is_read_as_well_as_a_nested_one(self):
        """Wazuh documents arrive both ways; a reader that handles one
        silently returns nothing for the other."""
        flat = {"_source": {"rule.description": "flat spelling", "@timestamp": "t"}}
        assert "flat spelling" in loop._summarise_hit(flat)

    def test_a_long_value_is_truncated_per_field_not_per_line(self):
        """So a 4KB command line cannot push the rule description off the
        end — the field a reader needs most is the one a naive truncation
        loses first."""
        hit = {"_source": {
            "rule": {"description": "the thing that matters"},
            "data": {"win": {"eventdata": {"commandLine": "x" * 5000}}},
        }}
        line = loop._summarise_hit(hit)
        assert "the thing that matters" in line
        assert len(line) < 500

    def test_zero_matches_is_stated_as_a_negative_answer(self):
        """A test that genuinely found nothing has answered its question, and
        must not read the same as one that could not look."""
        def siem(**_k):
            return {"available": True, "matched": 0, "complete": True,
                    "summary": "0 event(s) read, which is all 0 that match. "
                               "No event matched, so this question has a negative "
                               "answer rather than no answer."}

        state = _run(_model(_hypotheses(), _verdict()), siem=siem)
        test = state["rounds"][0]["stages"][2]["tests"][0]
        assert test["status"] == "answered"
        assert "negative answer" in test["answer"]


class TestTheViewExistsBeforeTheWorkDoes:
    """**What "only shown after the result" meant.**

    Measured on two real runs: the loop began 17 and 19 seconds after the run
    did, and until it began the payload had no `analysis_loop` key at all. So
    for the first fifth of the wait the page had nothing to render, and the
    panel appeared rather than filled — which is indistinguishable, from the
    analyst's side, from it only arriving at the end.
    """

    def test_a_fresh_state_declares_every_preflight_stage_as_pending(self):
        state = loop.new_state()
        assert [s["key"] for s in state["preflight"]] == [
            "log_context", "extraction", "collectors"
        ]
        assert {s["status"] for s in state["preflight"]} == {"pending"}
        assert state["status"] == "running"
        assert state["rounds"] == []

    def test_a_fresh_state_is_publishable_before_anything_has_run(self):
        """It has to survive the same JSON round-trip the finished state does,
        or the first write of every run fails silently in the writer's guard."""
        import json

        assert json.loads(json.dumps(loop.new_state()))["status"] == "running"

    def test_marking_a_stage_publishes_immediately(self):
        seen = []
        state = loop.new_state()
        loop.mark_preflight(state, "log_context", "complete",
                            detail="598 event(s)", emit=seen.append)
        assert len(seen) == 1
        stage = next(s for s in state["preflight"] if s["key"] == "log_context")
        assert stage["status"] == "complete"
        assert stage["detail"] == "598 event(s)"

    def test_marking_an_unknown_stage_is_a_no_op_not_a_crash(self):
        state = loop.new_state()
        loop.mark_preflight(state, "not_a_stage", "complete")
        assert {s["status"] for s in state["preflight"]} == {"pending"}

    def test_marking_with_no_state_does_nothing(self):
        """The pipeline calls this unconditionally; a run with progress
        switched off must not pay an exception for it."""
        loop.mark_preflight(None, "extraction", "complete")

    def test_the_rounds_append_to_the_published_state_rather_than_replacing_it(self):
        """The analyst has already watched the preflight stages finish. A loop
        that built a fresh state would blank them mid-run."""
        state = loop.new_state()
        loop.mark_preflight(state, "extraction", "complete", detail="2 indicators")
        returned = _run(_model(_hypotheses(), _verdict()), state=state)

        assert returned is state, "run_loop must fill the state it was given"
        extraction = next(s for s in state["preflight"] if s["key"] == "extraction")
        assert extraction["status"] == "complete"
        assert extraction["detail"] == "2 indicators"
        assert len(state["rounds"]) == 1

    def test_without_a_state_the_loop_still_builds_its_own(self):
        """The control: the parameter is an optimisation for the pipeline, not
        a requirement, and every other test here relies on that."""
        state = _run(_model(_hypotheses(), _verdict()))
        assert state["preflight"], "a self-built state still declares its stages"
