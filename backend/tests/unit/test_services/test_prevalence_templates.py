r"""Prevalence as a template: the answer channel, and the hostnames in it.

Backlog 55 step 4. A prevalence template comes back with an answer about a
population rather than with events, and the answer **names hosts** — which
makes the first test in this file the one that matters. The gathering loop
exists to keep real estate identifiers out of the record and away from the
model; a new result channel is a new way for one to get in, and the first
version of the selector tokenisation put a real hostname straight into the
record before a test caught it.

So: the leak test first, then the shape.
"""

from __future__ import annotations

import json

import pytest

from app.services import token_boundary as tb
from app.services.context_gathering import loop as gl
from app.services.context_gathering import playbook as pb

REAL_HOSTS = ("EXPDC001", "EXPFS002", "EXPWS003")
REAL_PIPE = "SfxCA_259434296"


class _PopulationSource:
    """A source that answers population questions with REAL host names."""

    name = "wazuh-opensearch"
    kind = "siem"

    def __init__(self, *, hosts=REAL_HOSTS, complete=True, refusal=None,
                 raises=None, answer=None):
        self._hosts = hosts
        self._complete = complete
        self._refusal = refusal
        self._raises = raises
        self._answer = answer
        self.asked: list[tuple[str, dict]] = []

    def query(self, template, arguments):  # pragma: no cover - never routed here
        raise AssertionError(f"a prevalence template reached query(): {template}")

    def prevalence(self, template, arguments):
        self.asked.append((template, dict(arguments)))
        if self._raises is not None:
            raise self._raises
        if self._answer is not None:
            return self._answer
        return {
            "tenant_id": "c00",
            "field": "data.win.eventdata.pipeName",
            "value": REAL_PIPE,
            "window": {"start": "2026-10-15T00:00:00+00:00",
                       "end": "2026-10-22T00:00:00+00:00"},
            "documents": {"matched": 41, "relation": "eq", "returned": 0,
                          "truncated": False, "complete": False,
                          "description": "41 document(s)"},
            "hosts": {
                "field": "agent.name",
                "values": [{"value": h, "documents": 7} for h in self._hosts],
                "distinct_returned": len(self._hosts),
                "other_documents": 0 if self._complete else 19,
                "limit": 50, "shards_failed": 0, "asked": True,
                "complete": self._complete,
            },
            "forwarded_documents": {"matched": 2, "relation": "eq",
                                    "returned": 0, "truncated": False,
                                    "complete": False, "description": "2"},
            "indices_searched": ["wazuh-alerts-4.x-2026.10.22"],
            "refusal": self._refusal,
            # Prose built from the real names — must not survive.
            "description": (
                f"pipeName={REAL_PIPE!r}: 41 document(s) on "
                f"{len(self._hosts)} host(s) including {REAL_HOSTS[0]}"
            ),
        }


def _run(source, *, template="pipe_prevalence", selector="pipe",
         value=REAL_PIPE, investigation_id="prev-1"):
    boundary = tb.in_memory(tenant_id="c00", investigation_id=investigation_id)
    # The loop's own selector tokenisation, not a kind invented here. `pipe`
    # has no declared kind: it goes through the pattern pass and comes back
    # unchanged, deliberately — a pipe name is not an identifier of this
    # customer's estate, and tokenising it would be the over-tokenisation that
    # buys no safety and costs the analysis. Only `host` and `user` are
    # declared kinds. Using the real function here is the point: a test that
    # tokenises differently from the loop proves nothing about the loop.
    token = gl._tokenise_selectors(boundary, {selector: value})[selector]
    outcome = gl._run_one(
        boundary=boundary,
        registry={"siem": source},
        template=pb.TEMPLATES[template],
        token_arguments={selector: token},
        origin="playbook",
        budget=gl.Budget(),
    )
    return outcome, boundary


# ── the leak test ───────────────────────────────────────────────────────────

def test_no_real_hostname_reaches_the_record():
    """**The one that matters.** The answer names hosts; the record must hold
    tokens. Asserted over the serialised outcome rather than field by field,
    so a host name surviving anywhere in it — including somewhere this test
    did not think to look — fails.
    """
    source = _PopulationSource()
    outcome, _ = _run(source)

    serialised = json.dumps(outcome.as_json())
    for host in REAL_HOSTS:
        assert host not in serialised, (
            f"{host} reached the record: {serialised}"
        )

    tokens = [v["value"] for v in outcome.answer["hosts"]["values"]]
    assert len(tokens) == len(REAL_HOSTS)
    assert all(t.startswith("[HOST_") for t in tokens), tokens
    assert len(set(tokens)) == len(REAL_HOSTS), "three hosts must be three tokens"


def test_the_source_is_given_the_real_value_and_the_record_is_not():
    """The boundary sits at the call, not before it. The source must receive
    the real pipe name — otherwise it queries a token and matches nothing —
    while the record keeps the token it was given."""
    source = _PopulationSource()
    outcome, _ = _run(source)

    assert source.asked == [("pipe_prevalence", {"pipe": REAL_PIPE})]
    # The subject comes back as whatever the record already holds for it —
    # the token argument — rather than as the service's own copy of the real
    # value. For a pipe those are the same string, because a pipe name is not
    # tokenised; the assertion is that the record's own argument is the
    # source of truth, which is what keeps a HOST subject from leaking when a
    # host-keyed prevalence template is added.
    assert outcome.answer["value"] == outcome.arguments["pipe"]


def test_a_multi_selector_template_drops_the_subject_rather_than_guessing():
    """With two selectors there is no way to tell which one the service's
    `value` refers to, and a wrong guess puts a real value in the record. The
    key is dropped instead — the failure that cannot leak.

    Constructed directly rather than through a template, because both
    prevalence templates are single-selector today and this guards the shape
    a third one could take.
    """
    boundary = tb.in_memory(tenant_id="c00", investigation_id="multi")
    answer = {"value": REAL_PIPE, "hosts": {"values": []}}
    out = gl._tokenise_answer(boundary, answer, {"pipe": "[P_1]", "host": "[HOST_1]"})
    assert "value" not in out
    assert REAL_PIPE not in json.dumps(out)


def test_the_services_prose_is_dropped_rather_than_tokenised():
    """`description` is built by the service from real names. Running a
    detector over prose is how identifiers reached the model on the path this
    stage replaced, so it is dropped — every fact in it is in the structured
    fields beside it."""
    outcome, _ = _run(_PopulationSource())
    assert "description" not in outcome.answer


def test_one_host_seen_twice_is_one_token():
    """Two tokens for one machine would make the same host read as two, which
    inflates every prevalence answer taken from the record."""
    source = _PopulationSource(hosts=("EXPDC001", "EXPDC001"))
    outcome, _ = _run(source)
    tokens = [v["value"] for v in outcome.answer["hosts"]["values"]]
    assert len(set(tokens)) == 1, tokens


# ── the answer channel ──────────────────────────────────────────────────────

def test_a_prevalence_outcome_carries_no_events():
    """The two channels never both populate. A count in `events` would be
    deduped on a `key` it has not got and counted by the stop rule as
    occurrences it does not represent."""
    outcome, _ = _run(_PopulationSource())
    assert outcome.events == []
    assert outcome.answer is not None


def test_zero_other_hosts_is_collected_and_never_empty():
    """A value peculiar to this one machine is a real and useful answer. The
    event path calls an empty result `empty`; here that would turn the most
    interesting answer into a non-answer."""
    outcome, _ = _run(_PopulationSource(hosts=()))
    assert outcome.status == "collected"
    assert outcome.answer["hosts"]["values"] == []


def test_a_truncated_host_list_keeps_its_incompleteness_in_the_record():
    """`other_documents > 0` must survive into the record, or a reader counts
    the tokens and publishes a floor as a total."""
    outcome, _ = _run(_PopulationSource(complete=False))
    assert outcome.answer["hosts"]["complete"] is False
    assert outcome.answer["hosts"]["other_documents"] == 19


# ── failure is named, never empty ───────────────────────────────────────────

def test_a_source_that_answers_no_populations_is_check_failed_by_name():
    """A gap in the source is not an absence in the estate."""
    class EventsOnly:
        name = "falcon"
        kind = "edr"

        def query(self, template, arguments):
            return []

    outcome, _ = _run(EventsOnly())
    assert outcome.status == "check_failed"
    assert "falcon" in outcome.reason
    assert outcome.absence["kind"] == "check_failed"
    assert "unknown — not nowhere" in outcome.absence["reason"]


def test_a_source_that_raises_is_check_failed_and_not_an_empty_answer():
    outcome, _ = _run(_PopulationSource(raises=RuntimeError("cluster down")))
    assert outcome.status == "check_failed"
    assert "RuntimeError" in outcome.reason
    assert outcome.answer is None


def test_a_refusal_inside_the_answer_becomes_check_failed():
    """`host_prevalence` reports an unreadable cluster as a refusal rather
    than raising. The loop must not read that as a collected answer."""
    refusal = {"absent": True, "kind": "check_failed",
               "reason": "The cluster could not be read.", "raw": "x"}
    outcome, _ = _run(_PopulationSource(refusal=refusal))
    assert outcome.status == "check_failed"
    assert outcome.absence == refusal
    assert "could not be read" in outcome.reason


def test_a_source_answering_with_the_wrong_shape_is_check_failed():
    """A list where an answer was expected is a source contract break, and it
    must not fall through to 'nothing found'."""
    outcome, _ = _run(_PopulationSource(answer=[]))
    assert outcome.status == "check_failed"
    assert "not a prevalence answer" in outcome.reason


# ── the declarations ────────────────────────────────────────────────────────

def test_both_new_templates_declare_prevalence_and_are_pivotable():
    for name in ("service_prevalence", "pipe_prevalence"):
        template = pb.TEMPLATES[name]
        assert template.answers_with == pb.PREVALENCE, name
        assert template.source_kind == pb.SIEM, name
        # One query whatever the answer — the fan-out cap as a property of the
        # template rather than a rule a caller must honour.
        assert template.pivotable is True, name


def test_every_template_declares_a_known_answer_kind():
    """Derived, so a template added with a typo in `answers_with` is routed
    nowhere and this says so."""
    unknown = {t.name: t.answers_with for t in pb.TEMPLATES.values()
               if t.answers_with not in pb.ANSWER_KINDS}
    assert unknown == {}, unknown


def test_the_selector_vocabulary_is_derived_from_the_templates():
    """It was a hand-kept tuple of six that nothing read, and it had already
    drifted: `filename` was in use by two templates and never in the list."""
    assert "filename" in pb.SELECTORS, "the drift this derivation fixes"
    assert "service" in pb.SELECTORS and "pipe" in pb.SELECTORS
    for template in pb.TEMPLATES.values():
        for selector in template.selectors:
            assert selector in pb.SELECTORS, (template.name, selector)


def test_the_pipe_rows_ask_the_prevalence_question():
    """Sysmon 17 and 18 are 36% of the corpus, which is where this earns
    anything. `pipe_creator` answers who opened it here; prevalence answers
    whether the name is ordinary across the estate."""
    for event_class in ("17", "18"):
        assert "pipe_prevalence" in pb.PLAYBOOK[event_class], event_class
        assert "pipe_creator" in pb.PLAYBOOK[event_class], event_class


def test_the_service_row_replaced_a_template_that_had_no_source():
    """4697 is "a service was installed". The row's note said no configured
    source could answer the service question; the Wazuh store always could,
    once there was a way to ask a population question of it."""
    assert "service_prevalence" in pb.PLAYBOOK["4697"]


def test_share_prevalence_is_still_not_a_template():
    """`shareName` is on 2 events, so an answer would be a real negative about
    a field nobody populates — the reason `source_address_logons` is declined."""
    assert "share_prevalence" not in pb.TEMPLATES
    assert "share_name_prevalence" not in pb.TEMPLATES


# ── the source routing ──────────────────────────────────────────────────────

def test_the_siem_source_maps_each_prevalence_template_to_its_field():
    from app.services.context_gathering.siem_source import PREVALENCE_FIELDS

    assert PREVALENCE_FIELDS["service_prevalence"] == "data.win.eventdata.serviceName"
    assert PREVALENCE_FIELDS["pipe_prevalence"] == "data.win.eventdata.pipeName"
    # Not in ANSWERS: `query` must never serve them.
    from app.services.context_gathering.siem_source import ANSWERS
    assert not set(PREVALENCE_FIELDS) & set(ANSWERS)


def test_the_siem_source_refuses_an_unknown_prevalence_template():
    from datetime import datetime, timezone

    from app.services.context_gathering.mock_source import SourceUnavailable
    from app.services.context_gathering.siem_source import SiemSource

    source = SiemSource(tenant_id="c00",
                        alert_time=datetime(2026, 10, 22, tzinfo=timezone.utc))
    with pytest.raises(SourceUnavailable, match="not a prevalence template"):
        source.prevalence("host_logons", {"host": "H1"})


def test_the_siem_source_refuses_a_prevalence_with_no_value():
    from datetime import datetime, timezone

    from app.services.context_gathering.mock_source import SourceUnavailable
    from app.services.context_gathering.siem_source import SiemSource

    source = SiemSource(tenant_id="c00",
                        alert_time=datetime(2026, 10, 22, tzinfo=timezone.utc))
    with pytest.raises(SourceUnavailable, match="no selector value"):
        source.prevalence("pipe_prevalence", {"pipe": ""})
