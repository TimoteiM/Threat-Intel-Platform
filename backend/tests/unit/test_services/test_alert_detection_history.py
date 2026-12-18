"""The detection's own history, and the ways it must not be read.

The whole point of this block is to answer a question the report used to hand
back to the analyst, so the tests that matter are not "does it count" but
"does it say what a count is worth". Every assertion below is about the
framing: that a proportion arrives with the estate's own rate beside it, that
the non-benign minority is never lost in the majority, and that a lookup
nobody could perform produces nothing rather than a confident zero.
"""

from datetime import datetime, timedelta, timezone

import pytest

from app.services import alert_detection_history as svc


def _history(**overrides):
    base = {
        "key": "rule_id+name",
        "key_value": "103515 / AMSI Provider or COM Registration Tampering",
        "days": 90,
        "runs": 108,
        "verdicts": {"benign": 104, "suspicious": 4},
        "last_seen": "2026-11-26T09:29:07.198562+00:00",
        "tenant_scoped": True,
        "baseline_runs": 18073,
        "baseline_verdicts": {
            "benign": 12658, "inconclusive": 3082, "suspicious": 2044, "malicious": 289,
        },
    }
    base.update(overrides)
    return base


# ── the key: which runs are "the same detection" ─────────────────────────────

def test_both_columns_key_the_lookup_when_both_are_present():
    """Neither column is the grain alone.

    Measured over 90 days: rule 60602 carries 14 distinct detection names and
    the name "System Processes Execution from Untypical Paths" arrives under
    13 distinct rule ids. A base rate pooled across either of those is a rate
    about a different population than the alert being judged.
    """
    clause = svc._key_clause("103515", "AMSI Provider or COM Registration Tampering")
    rendered = str(clause)
    assert "detection_rule_id" in rendered
    assert "detection_name" in rendered


@pytest.mark.parametrize(
    "rule_id, detection_name, expected",
    [
        ("103515", None, "detection_rule_id"),
        (None, "AMSI Provider or COM Registration Tampering", "detection_name"),
    ],
)
def test_either_column_alone_still_keys_the_lookup(rule_id, detection_name, expected):
    assert expected in str(svc._key_clause(rule_id, detection_name))


def test_no_key_at_all_asks_nothing():
    """Not an empty result — no question.

    `counts_sync` must return {} rather than a zero, because a run that names
    no detection has no history to be empty of. A zero here would be read as
    "this detection has never fired before", which is a statement about the
    estate that nobody made.
    """
    assert svc._key_clause(None, None) is None
    assert svc.counts_sync(rule_id=None, detection_name=None, tenant_id="c00") == {}


def test_a_lookup_that_asks_nothing_never_touches_the_database(monkeypatch):
    """The guard is before the connection, not inside the query.

    Patched at `Session`, the thing this module calls, rather than at the
    engine underneath it — a test that patches a layer below the mistake
    agrees with the mistake.
    """
    def explode(*args, **kwargs):  # pragma: no cover - must not run
        raise AssertionError("a keyless lookup opened a session")

    monkeypatch.setattr(svc, "Session", explode)
    assert svc.counts_sync(rule_id=None, detection_name=None, tenant_id="c00") == {}


# ── failure is not an answer ─────────────────────────────────────────────────

def test_a_database_failure_returns_nothing_and_does_not_raise(monkeypatch):
    """A base rate is context, not evidence. Losing it must not lose the run.

    And it must not come back as `runs: 0` either: an investigation that
    failed to look is not an investigation that found none.
    """
    class Boom:
        def __init__(self, *a, **k):
            raise RuntimeError("connection refused")

    monkeypatch.setattr(svc, "Session", Boom)
    assert svc.counts_sync(
        rule_id="103515", detection_name="x", tenant_id="c00"
    ) == {}


def test_a_failed_lookup_and_a_real_zero_produce_the_same_empty_block():
    """Both produce no block — which is why the caller records `sent`.

    This is the container-defaults trap: the digest cannot distinguish them,
    so the distinction has to live outside it. Asserted here so that anyone
    who later makes `digest` "helpfully" announce an empty history sees why
    it does not.
    """
    assert svc.digest({}) == ""
    assert svc.digest(_history(runs=0, verdicts={})) == ""


# ── the framing, which is the feature ────────────────────────────────────────

def test_the_digest_states_the_counts_and_the_window():
    text = svc.digest(_history())
    assert "108 other time(s)" in text
    assert "104 benign" in text and "4 suspicious" in text
    assert "last 90 days" in text


def test_a_proportion_never_appears_without_the_estate_rate_beside_it():
    """96% benign means nothing until you know the estate runs at 70%.

    This platform concluded benign on 12,658 of 18,073 investigations in the
    same window. A rule quoted at 96% against an unstated 70% reads as
    "almost always fine"; quoted against a stated 70% it reads as "somewhat
    quieter than average", which is what it is.
    """
    text = svc.digest(_history())
    assert "96.3% benign" in text
    assert "70.0% benign" in text
    # And the comparison is explicitly a comparison, not two loose numbers.
    assert "For comparison" in text


def test_no_baseline_means_no_proportion_is_quoted_at_all():
    text = svc.digest(_history(baseline_runs=0, baseline_verdicts={}))
    assert "108 other time(s)" in text
    assert "% benign" not in text
    assert "For comparison" not in text


def test_the_block_says_it_is_a_base_rate_and_not_a_verdict():
    """The sentence this whole module exists to carry.

    A ranking score read as a verdict has already shipped in this codebase
    once. The counts and the disclaimer are one unit; a change that keeps the
    numbers and drops this line should fail.
    """
    text = svc.digest(_history())
    assert "BASE RATE" in text
    assert "not a verdict on the alert you are reading" in text
    assert "decide this alert on its own evidence" in text


def test_the_non_benign_minority_is_called_out_separately():
    """Four of 108 is the part a majority would otherwise swallow.

    If this detection had only ever been benign the model can lean on that;
    because it has been suspicious four times, the interesting question is
    what separated those four — and the block has to ask it, not bury it in
    a breakdown line the model may skim.
    """
    text = svc.digest(_history())
    assert "has NOT always been benign here" in text
    assert "4 suspicious" in text


def test_a_uniformly_benign_history_makes_no_such_claim():
    text = svc.digest(_history(runs=50, verdicts={"benign": 50}))
    assert "has NOT always been benign here" not in text
    assert "BASE RATE" in text


def test_malicious_history_is_called_out_too():
    text = svc.digest(_history(runs=20, verdicts={"benign": 18, "malicious": 2}))
    assert "2 malicious" in text
    assert "has NOT always been benign here" in text


def test_too_few_runs_is_called_an_anecdote_rather_than_a_rate():
    """Below `MIN_RUNS_TO_QUOTE` the honest word is "hint", not "4 of 4".

    Same threshold as `detection_quality_service.MIN_ALERTS_TO_SCORE`, so the
    two surfaces cannot disagree about when a count becomes a rate.
    """
    text = svc.digest(_history(runs=2, verdicts={"benign": 2}))
    assert "too few to be a rate" in text
    assert "BASE RATE" not in text


def test_enough_runs_is_called_a_rate():
    text = svc.digest(_history(runs=svc.MIN_RUNS_TO_QUOTE, verdicts={"benign": 5}))
    assert "too few to be a rate" not in text
    assert "BASE RATE" in text


def test_the_block_always_asks_what_makes_this_one_different():
    """Otherwise the base rate is a reason to close, which is the whole risk.

    Present on every branch — anecdote, rate, uniform, mixed — because the
    branch a given alert takes is not something the prompt author chose.
    """
    for history in (
        _history(),
        _history(runs=2, verdicts={"benign": 2}),
        _history(runs=50, verdicts={"benign": 50}),
        _history(baseline_runs=0, baseline_verdicts={}),
    ):
        assert "different from the usual ones" in svc.digest(history)


def test_the_block_says_the_current_alert_is_excluded():
    """A base rate that includes the alert it is used to judge is circular."""
    assert "Excludes the alert you are reading" in svc.digest(_history())


def test_the_block_is_bounded():
    """Context for a judgement must not crowd out the evidence."""
    text = svc.digest(_history())
    assert len(text.splitlines()) <= svc.MAX_LINES


# ── scope ────────────────────────────────────────────────────────────────────

def test_the_statement_is_pinned_to_the_tenant_when_one_is_given():
    since = datetime.now(timezone.utc) - timedelta(days=90)
    clause = svc._key_clause("103515", "AMSI")
    with_tenant = str(svc._verdict_statement(clause, "c00", since, None))
    assert "tenant_id" in with_tenant


def test_without_a_tenant_nothing_is_silently_pooled_across_customers():
    """Stated because the dangerous direction is the quiet one.

    A tenant filter that disappears still returns a plausible number, built
    from other customers' estates — nothing about the result looks wrong. So
    the positive case is asserted too: a filter that is always absent would
    pass a test that only checks it can be absent.
    """
    since = datetime.now(timezone.utc) - timedelta(days=90)
    clause = svc._key_clause("103515", "AMSI")
    assert "tenant_id" not in str(svc._verdict_statement(clause, None, since, None))
    assert "tenant_id" in str(svc._verdict_statement(clause, "c00", since, None))


def test_the_current_run_is_excluded_from_its_own_base_rate():
    """And included when no run id is given, which is the control.

    Pinned to the `id` column by name: an exclusion that drifted onto any
    other column would still render a `!=` and satisfy a looser assertion.
    """
    since = datetime.now(timezone.utc) - timedelta(days=90)
    clause = svc._key_clause("103515", "AMSI")
    excluded = str(svc._verdict_statement(clause, "c00", since, "some-run-id"))
    assert "alert_body_investigation_runs.id != " in excluded
    included = str(svc._verdict_statement(clause, "c00", since, None))
    assert "!=" not in included


def test_the_window_is_months_not_the_indicator_reuse_week():
    """7 days saw none of the 109 AMSI runs; its nearest predecessor was 22
    days old. The reuse window answers "is this lookup still fresh", which is
    a different question with a different natural scale.
    """
    assert svc.DEFAULT_DAYS == 90


# ── what the block is allowed to contain ─────────────────────────────────────

def test_the_digest_never_carries_the_detection_name():
    """`key_value` is recorded but never interpolated into the prompt.

    The identifier half of the outbound boundary is key-anchored: it finds
    `agentComputerName: X`, not a name in prose (measured in
    `test_alert_body_outbound_boundary`). So anything joined into this prompt
    has to keep identifiers out by construction rather than rely on being
    cleaned afterwards.

    The detection name is the place one would arrive. This platform's own
    AMSI rule name is 159 characters and embeds a full registry path with a
    CLSID; other rule names carry hostnames, because detection engineers put
    the tuned-out host in the rule title. None of that is needed in the block
    — the model already has the alert — so none of it goes in.
    """
    history = _history(key_value=(
        "103515 / AMSI provider registry object deleted: "
        r"HKLM\SOFTWARE\WOW6432Node\Microsoft\AMSI\Providers\{2781761E-28E0-4109-99FE-B9D127C57AFE}"
        " on EXP-4CHWTG3"
    ))
    text = svc.digest(history)
    # The control: a block was produced at all, so the absences below mean
    # something.
    assert "108 other time(s)" in text
    assert "AMSI" not in text
    assert "HKLM" not in text
    assert "EXP-4CHWTG3" not in text
    assert "103515" not in text


def test_the_digest_is_counts_words_and_dates_and_nothing_else():
    """A structural bound on what can reach the model from this module.

    Everything interpolated is either an integer this module summed, a
    verdict name from a 20-character enum column, or an ISO timestamp. The
    assertion is deliberately crude — no backslash, no @, no braces — because
    those are the shapes a path, an account or a CLSID would arrive in.
    """
    text = svc.digest(_history())
    for shape in ("\\", "@", "{", "}", "://"):
        assert shape not in text, f"{shape!r} reached the prompt from this module"
