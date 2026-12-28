"""The analysis loop: competing hypotheses, tests against the estate, a verdict.

Today an alert is one model call that returns a finished report. The analyst
waits a median 29 seconds (p90 77) watching a spinner, and what comes back is a
conclusion with no visible working. This runs the analysis as rounds instead,
and records each stage as it finishes so the wait shows the work.

The stages, per round:

    hypotheses  competing explanations, at least one benign and one malicious
    enrichment  what is already known about the alert's indicators
    testing     each hypothesis's discriminating question, asked of the estate
    playbook    the playbook's own questions, answered over the same evidence
    verdict     scoring, the gaps that remain, and whether to go round again

**Why hypotheses rather than a better prompt.** This codebase has recorded six
defects of one shape: two states of the world produce identical observations
and the verdict picks one without noticing the other exists. An EDR deleting
its own AMSI provider and an attacker deleting it look the same in the
registry. The loop is that discipline made structural — a round that cannot
name a competing explanation has to say so, and a test that would separate two
hypotheses is worth more than another paragraph about one of them.

**What the model is not allowed to decide.** Tests run against this tenant's
log store, so the model proposes *what to look for* and never *where*:

* the host, the tenant pin and the time window are supplied by this module
  from the run, never read out of the model's answer;
* a test whose value comes back as an unresolved boundary token is refused
  rather than guessed at, because a token that reached the model is a
  hostname we deliberately withheld;
* a role with no source behind it is answered `unanswerable` with the stores
  that were searched named — there is no asset inventory on this deployment,
  and "no evidence of authorisation" must not be reachable by never looking.

That last one is the rule this platform keeps relearning: an absence has a
scope the way a number has a population.
"""

from __future__ import annotations

import logging
import re
import time
from collections.abc import Callable, Mapping, Sequence
from datetime import datetime, timedelta, timezone
from typing import Any

logger = logging.getLogger(__name__)

#: The stages of one round, in order. The UI renders this list, so a stage that
#: did not run still appears — with the reason it did not.
STAGE_KEYS: tuple[tuple[str, str], ...] = (
    ("hypotheses", "Hypotheses"),
    ("enrichment", "Enrichment"),
    ("testing", "Testing"),
    ("playbook", "Playbook walk"),
    ("verdict", "Verdict"),
)

#: Roles a test can be routed to, and the source that answers each. A role not
#: in this mapping is a defect in the prompt, not an unanswerable question, and
#: is recorded as such.
ROLE_SOURCES: dict[str, str] = {
    "siem": "the tenant's OpenSearch log store",
    "intel": "indicator enrichment already collected for this alert",
    "assets": "an asset inventory",
}

#: How many rounds at most. Two is not a guess: the existing indicator loop
#: (`analyst/orchestrator.run_analyst`) caps at three iterations and the third
#: almost never changes the answer, while each round here costs two model calls
#: on every alert.
DEFAULT_MAX_ROUNDS = 2

#: How wide a test may look around the alert, in minutes either side.
TEST_WINDOW_MINUTES = 60

#: Hits a single test may return. A test is a question with a yes/no shape, so
#: the count and a handful of examples answer it; the count is read through
#: `Coverage` so a bounded read cannot be quoted as a total.
TEST_MAX_HITS = 50

#: How much of a test's answer is kept. Sized to hold `SAMPLE_EVENTS`
#: rendered events rather than chosen round: at 400 the samples were clipped
#: to a single truncated line, and the model was then asked to decide on it.
ANSWER_CHARS = 2400

#: How many matching events a test shows the model. Enough to read a pattern,
#: few enough that four tests a round do not crowd out the alert itself.
SAMPLE_EVENTS = 5

_TOKEN_SHAPED = re.compile(r"\[[A-Z]+_[0-9a-f]{6,}_\d+\]|\[[A-Z]+_\d+\]")


# ── the shape the model must answer in ────────────────────────────────────────

HYPOTHESIS_SYSTEM = """\
You are a senior SOC analyst forming competing explanations for one alert.

Your job in this step is NOT to decide. It is to lay out the explanations that
the evidence so far cannot yet separate, and for each one, the single question
that would most cleanly confirm or kill it.

Rules:

1. Give between two and four hypotheses. At least one must be benign and at
   least one must be malicious. If the alert looks obviously benign, the
   malicious hypothesis is the one where the benign appearance is the attack —
   name it anyway. Two explanations that produce the same observation are the
   reason this step exists.
2. Each hypothesis gets one to three tests. A test is a question answerable by
   searching logs or enrichment data, not by reasoning. "Was this expected?" is
   not a test. "Did any process other than the EDR write that key in the
   24 hours before the alert?" is.
3. Prefer a test that separates two hypotheses over one that merely adds detail
   to one of them.
4. For a test you want run against the log store, set "role" to "siem" and
   fill "event_ids" and/or "field" and "value" with values taken verbatim from
   the alert. Do not invent a hostname, a time range or a tenant — those are
   supplied for you and anything you write there is ignored.
5. Placeholder tokens such as [HOST_ab12cd_1] are deliberate. Never put one in
   a test's "value": a test keyed on a token cannot be run.

Return ONLY JSON of this shape:

{"hypotheses": [
  {"stance": "benign" | "malicious",
   "statement": "one sentence",
   "tests": [
     {"role": "siem" | "intel" | "assets",
      "question": "the question in words",
      "event_ids": [12, 13],
      "field": "an index field name, or null",
      "value": "the value to look for, or null"}]}]}
"""

VERDICT_SYSTEM = """\
You are a senior SOC analyst closing out one round of analysis.

You are given the hypotheses from this round and the result of every test that
was run, including the tests that could not be run and why.

Rules:

1. Score every hypothesis as "supported", "weakened", "refuted" or "untested",
   and say which test result did it. A hypothesis nobody tested is "untested" —
   never "refuted" by silence. A test that found nothing refutes a hypothesis
   only if that hypothesis predicted something would be there.
2. An absence is only evidence when something was actually searched. If a test
   was unanswerable, it supports nothing in either direction.
3. State the gaps explicitly: what you would still need to settle this.
4. Ask for another round only if there is a specific test you can name that was
   not run and would change the answer. Wanting more confidence is not a
   reason.
5. The verdict must be one of: benign, suspicious, malicious, inconclusive.
   "inconclusive" is a legitimate answer and is better than a guess.

Return ONLY JSON of this shape:

{"scores": [{"hypothesis": "H1", "score": "supported", "because": "..."}],
 "verdict": "benign",
 "confidence": "low" | "medium" | "high",
 "reasoning": "two or three sentences",
 "gaps": ["..."],
 "another_round": false,
 "next_test": "the one test worth another round, or null"}
"""


# ── small helpers ─────────────────────────────────────────────────────────────


#: The work that happens before the first round, as stages of the same view.
#:
#: Added on 2026-12-28 after the first thing a user saw was nothing. Measured
#: on two real runs: the loop began 17 and 19 seconds after the run did, and
#: the page had no `analysis_loop` key at all until then — so the panel popped
#: into existence a third of the way through the wait, which is the complaint
#: "it is only shown after the result" describes exactly. These are published
#: as `pending` the moment the run starts, so the view exists before the work
#: does and fills in rather than appearing.
PREFLIGHT_KEYS: tuple[tuple[str, str], ...] = (
    ("log_context", "Log retrieval"),
    ("extraction", "Indicator extraction"),
    ("collectors", "Indicator enrichment"),
)


def new_state() -> dict[str, Any]:
    """An empty loop state, with every stage declared and none of it done.

    Published before any work starts. A reader must be able to tell "this run
    has not got there yet" from "this run has nothing to show", and the only
    way to do that is to declare the stages up front — the same reason
    `_new_round` declares all five of its own.
    """
    return {
        "status": "running",
        "started_at": datetime.now(timezone.utc).isoformat(),
        "preflight": [_stage(k, label) for k, label in PREFLIGHT_KEYS],
        "rounds": [],
        "evidence": [],
        "verdict": None,
        "confidence": None,
        "gaps": [],
        "model_calls": 0,
        "tests_run": 0,
        "tests_unanswerable": 0,
    }


def mark_preflight(
    state: dict[str, Any] | None,
    key: str,
    status: str,
    *,
    detail: str | None = None,
    emit: Callable[[dict[str, Any]], None] | None = None,
) -> None:
    """Move one preflight stage, and publish. Never raises.

    Never raises because this is called from the middle of the pipeline at
    points where a progress view must not be able to cost an analysis.
    """
    try:
        if not state:
            return
        for stage in state.get("preflight") or ():
            if stage.get("key") == key:
                stage["status"] = status
                if detail:
                    stage["detail"] = detail
                break
        if emit is not None:
            emit(state)
    except Exception as exc:  # noqa: BLE001
        logger.debug("Could not mark preflight stage %s: %s", key, exc)


def _now_ms() -> int:
    return int(time.time() * 1000)


def _stage(key: str, label: str) -> dict[str, Any]:
    return {"key": key, "label": label, "status": "pending", "duration_ms": None}


def _new_round(ordinal: int) -> dict[str, Any]:
    return {
        "ordinal": ordinal,
        "status": "running",
        "stages": [_stage(k, label) for k, label in STAGE_KEYS],
    }


def _find_stage(round_: Mapping[str, Any], key: str) -> dict[str, Any]:
    for stage in round_["stages"]:
        if stage["key"] == key:
            return stage
    raise KeyError(key)


def looks_tokenised(value: Any) -> bool:
    """Whether `value` still carries a boundary token.

    Used to refuse a test rather than run it on a placeholder. The check is
    deliberately on the *written* shapes a model produces, scoped and bare,
    because the model is what wrote this value back.
    """
    return bool(_TOKEN_SHAPED.search(str(value or "")))


# ── the loop ──────────────────────────────────────────────────────────────────


def run_loop(
    *,
    alert_body: str,
    alert_digest: str,
    tenant_id: str | None,
    entity_host: str | None,
    alert_time: datetime | None,
    enrichment_summary: Sequence[Mapping[str, Any]] = (),
    playbook_questions: Sequence[str] = (),
    call_model: Callable[[str, str], tuple[Any | None, str]] | None = None,
    run_siem_test: Callable[..., Mapping[str, Any]] | None = None,
    protect: Callable[[str], str] | None = None,
    #: The state to fill. Passed in when the caller has already published a
    #: skeleton — the page is showing it by then, so building a second one
    #: here would blank the preflight stages the analyst just watched finish.
    state: dict[str, Any] | None = None,
    on_progress: Callable[[dict[str, Any]], None] | None = None,
    max_rounds: int = DEFAULT_MAX_ROUNDS,
) -> dict[str, Any]:
    """Run the loop and return its state.

    `on_progress` is called with the whole state after every stage, so the
    caller can persist it and the UI can poll. It is a callback rather than a
    database handle because this module must stay testable without one, and
    because the thing being streamed is the same object that is finally
    returned — there is no second representation to drift.

    Neither `call_model` nor `run_siem_test` is constructed here: both are the
    network, and a loop that builds its own is a loop whose tests patch what
    they are testing.
    """
    state = state if state is not None else new_state()

    def emit() -> None:
        if on_progress is not None:
            try:
                on_progress(state)
            except Exception as exc:  # noqa: BLE001 — progress must never fail a run
                logger.warning("Analysis loop progress callback failed: %s", exc)

    # **Every prompt this loop sends goes through `protect` first.** The loop
    # composes its own text — the alert body, the carried hypotheses, the test
    # results — so it is a new outbound path, and a new outbound path that does
    # not tokenise is how hostnames reach a provider. Wrapping the caller here
    # rather than at each `call_model` site means a stage added later cannot
    # forget: there is one place that talks to the model and it is protected.
    #
    # The default is identity and that is a deliberate test affordance, not a
    # production default — `run_alert_body_investigation` always passes the
    # run's own boundary, and the test below asserts it.
    shield = protect or (lambda text: text)
    raw_caller = call_model or _default_call_model

    def caller(system: str, user: str) -> tuple[Any | None, str]:
        return raw_caller(system, shield(user))

    siem = run_siem_test or _default_siem_test

    emit()

    carried: list[dict[str, Any]] = []
    try:
        for ordinal in range(1, max(1, max_rounds) + 1):
            round_ = _new_round(ordinal)
            state["rounds"].append(round_)
            emit()

            hypotheses = _stage_hypotheses(
                state, round_, caller, emit,
                alert_body=alert_body, alert_digest=alert_digest, carried=carried,
            )
            _stage_enrichment(state, round_, emit, enrichment_summary)
            _stage_testing(
                state, round_, emit, hypotheses, siem,
                tenant_id=tenant_id, entity_host=entity_host, alert_time=alert_time,
            )
            _stage_playbook(state, round_, emit, playbook_questions, hypotheses)
            outcome = _stage_verdict(
                state, round_, caller, emit,
                hypotheses=hypotheses, alert_digest=alert_digest,
            )

            round_["status"] = "complete"
            emit()

            if not outcome.get("another_round") or ordinal >= max_rounds:
                break
            carried = [
                {"hypothesis": h, "scores": outcome.get("scores") or []}
                for h in hypotheses
            ]

        state["status"] = "complete"
    except Exception as exc:  # noqa: BLE001 — the loop is enrichment, never fatal
        logger.warning("Analysis loop failed: %s", exc, exc_info=True)
        state["status"] = "failed"
        state["error"] = f"{type(exc).__name__}: {exc}"
    state["finished_at"] = datetime.now(timezone.utc).isoformat()
    emit()
    return state


def _stage_hypotheses(
    state: dict[str, Any],
    round_: dict[str, Any],
    call_model: Callable[[str, str], tuple[Any | None, str]],
    emit: Callable[[], None],
    *,
    alert_body: str,
    alert_digest: str,
    carried: Sequence[Mapping[str, Any]],
) -> list[dict[str, Any]]:
    stage = _find_stage(round_, "hypotheses")
    stage["status"] = "running"
    emit()
    began = _now_ms()

    prompt = [f"=== ALERT ===\n{alert_body.strip()[:12000]}"]
    if alert_digest.strip():
        prompt.append(f"=== WHAT IS ALREADY KNOWN ===\n{alert_digest.strip()[:12000]}")
    if carried:
        prompt.append(
            "=== THE PREVIOUS ROUND ===\n"
            "These hypotheses were already scored. Do not repeat a test that "
            "was already run; propose what would separate what is still open.\n"
            + _render_carried(carried)
        )

    parsed, raw = call_model(HYPOTHESIS_SYSTEM, "\n\n".join(prompt))
    state["model_calls"] += 1

    hypotheses = _normalise_hypotheses(parsed)
    stage["duration_ms"] = _now_ms() - began

    if not hypotheses:
        stage["status"] = "failed"
        stage["reason"] = "the model did not return usable hypotheses"
        stage["raw_excerpt"] = (raw or "")[:400]
        emit()
        return []

    stances = {h["stance"] for h in hypotheses}
    stage["hypotheses"] = hypotheses
    stage["status"] = "complete"
    # Recorded, not corrected. A round that could only imagine one kind of
    # explanation is exactly the failure this loop exists to catch, and
    # silently adding a hypothesis of the missing stance would hide it.
    if len(stances) < 2:
        stage["single_stance"] = sorted(stances)[0] if stances else None
        state["gaps"].append(
            f"Round {round_['ordinal']} proposed only "
            f"{sorted(stances)[0] if stances else 'no'} explanations; no competing "
            "account of the same observation was tested."
        )
    emit()
    return hypotheses


def _render_carried(carried: Sequence[Mapping[str, Any]]) -> str:
    lines = []
    for entry in carried:
        hypothesis = entry.get("hypothesis") or {}
        lines.append(f"- {hypothesis.get('id')}: {hypothesis.get('statement')}")
        for score in entry.get("scores") or []:
            if score.get("hypothesis") == hypothesis.get("id"):
                lines.append(f"    scored {score.get('score')}: {score.get('because')}")
    return "\n".join(lines[:40])


def _normalise_hypotheses(parsed: Any) -> list[dict[str, Any]]:
    """The model's answer as a list this module can rely on, or empty.

    Tolerant of the two shapes a model returns — the object it was asked for
    and a bare list — and strict about everything after that: a hypothesis with
    no statement, or a stance that is not one of the two, is dropped rather
    than coerced into looking valid.
    """
    if isinstance(parsed, Mapping):
        raw = parsed.get("hypotheses")
    elif isinstance(parsed, list):
        raw = parsed
    else:
        raw = None
    if not isinstance(raw, list):
        return []

    out: list[dict[str, Any]] = []
    for item in raw:
        if not isinstance(item, Mapping):
            continue
        statement = str(item.get("statement") or "").strip()
        stance = str(item.get("stance") or "").strip().lower()
        if not statement or stance not in ("benign", "malicious"):
            continue
        hypothesis_id = f"H{len(out) + 1}"
        out.append({
            "id": hypothesis_id,
            "stance": stance,
            "statement": statement[:600],
            "tests": _normalise_tests(item.get("tests"), hypothesis_id),
        })
        if len(out) >= 4:
            break
    return out


def _normalise_tests(raw: Any, hypothesis_id: str) -> list[dict[str, Any]]:
    if not isinstance(raw, list):
        return []
    out: list[dict[str, Any]] = []
    for item in raw:
        if not isinstance(item, Mapping):
            continue
        question = str(item.get("question") or "").strip()
        if not question:
            continue
        role = str(item.get("role") or "siem").strip().lower()
        event_ids = [
            int(v) for v in (item.get("event_ids") or [])
            if str(v).strip().lstrip("-").isdigit()
        ][:8]
        out.append({
            "id": f"{hypothesis_id}T{len(out) + 1}",
            "hypothesis": hypothesis_id,
            "role": role,
            "question": question[:400],
            "event_ids": event_ids,
            "field": (str(item.get("field")).strip() if item.get("field") else None),
            "value": (str(item.get("value")).strip() if item.get("value") else None),
            "status": "pending",
        })
        if len(out) >= 3:
            break
    return out


def _stage_enrichment(
    state: dict[str, Any],
    round_: dict[str, Any],
    emit: Callable[[], None],
    enrichment_summary: Sequence[Mapping[str, Any]],
) -> None:
    """Deterministic: what the pipeline already looked up, as numbered evidence.

    No model call. The enrichment has already happened by the time the loop
    runs; this stage exists so the verdict can cite it by reference and so the
    analyst watching can see what the round had to work with.
    """
    stage = _find_stage(round_, "enrichment")
    stage["status"] = "running"
    emit()
    began = _now_ms()

    added = []
    for entry in enrichment_summary:
        ref = f"E{len(state['evidence']) + 1}"
        record = {
            "ref": ref,
            "kind": str(entry.get("kind") or "indicator"),
            "subject": str(entry.get("subject") or "")[:200],
            "summary": str(entry.get("summary") or "")[:400],
        }
        state["evidence"].append(record)
        added.append(ref)

    stage["values_checked"] = len(added)
    stage["evidence_refs"] = added
    stage["status"] = "complete" if added else "empty"
    if not added:
        stage["reason"] = "no indicator enrichment was available for this alert"
    stage["duration_ms"] = _now_ms() - began
    emit()


def _stage_testing(
    state: dict[str, Any],
    round_: dict[str, Any],
    emit: Callable[[], None],
    hypotheses: Sequence[Mapping[str, Any]],
    run_siem_test: Callable[..., Mapping[str, Any]],
    *,
    tenant_id: str | None,
    entity_host: str | None,
    alert_time: datetime | None,
) -> None:
    stage = _find_stage(round_, "testing")
    stage["status"] = "running"
    stage["tests"] = []
    emit()
    began = _now_ms()

    for hypothesis in hypotheses:
        for test in hypothesis.get("tests") or []:
            record = dict(test)
            stage["tests"].append(record)
            emit()
            _answer_test(
                state, record, run_siem_test,
                tenant_id=tenant_id, entity_host=entity_host, alert_time=alert_time,
            )
            emit()

    stage["status"] = "complete" if stage["tests"] else "empty"
    if not stage["tests"]:
        stage["reason"] = "no hypothesis proposed a testable question"
    stage["duration_ms"] = _now_ms() - began
    emit()


def _answer_test(
    state: dict[str, Any],
    test: dict[str, Any],
    run_siem_test: Callable[..., Mapping[str, Any]],
    *,
    tenant_id: str | None,
    entity_host: str | None,
    alert_time: datetime | None,
) -> None:
    role = test.get("role")

    def unanswerable(reason: str, searched: str | None) -> None:
        test["status"] = "unanswerable"
        test["reason"] = reason
        # The scope of the absence, beside it. "Not found" and "not looked
        # for" are different claims and this is where they stop being the
        # same bytes.
        test["searched"] = searched
        state["tests_unanswerable"] += 1

    if role not in ROLE_SOURCES:
        unanswerable(f"no source is wired for the role {role!r}", None)
        return

    if role == "assets":
        unanswerable(
            "this deployment has no asset inventory integration, so whether a "
            "binary is authorised to do this cannot be established here",
            "no store: an asset inventory is not configured for any tenant",
        )
        return

    if role == "intel":
        refs = [e["ref"] for e in state["evidence"] if e["kind"] == "indicator"]
        if not refs:
            unanswerable(
                "no indicator enrichment was collected for this alert",
                "indicator enrichment for this run",
            )
            return
        test["status"] = "answered"
        test["answer"] = (
            f"Answered from enrichment already collected: {', '.join(refs[:6])}."
        )
        test["evidence_refs"] = refs[:6]
        state["tests_run"] += 1
        return

    # role == "siem"
    if looks_tokenised(test.get("value")) or looks_tokenised(test.get("field")):
        unanswerable(
            "the test names a placeholder token rather than a real value, so "
            "it cannot be run",
            None,
        )
        return
    if not entity_host:
        unanswerable(
            "the alert carries no host, so a log search cannot be scoped to it",
            None,
        )
        return
    if not tenant_id:
        unanswerable(
            "the run has no tenant, and an unpinned log search is refused",
            None,
        )
        return

    if alert_time is None:
        # **Not "now".** Defaulting to the current time searches a window the
        # alert has nothing to do with and comes back with zero events, and a
        # zero from the wrong window is indistinguishable from a zero that
        # means something. `alert_log_context_service` refuses the same way
        # for the same reason: no parseable event time is no window to read.
        unanswerable(
            "the alert carries no event time, so there is no window to search",
            None,
        )
        return

    when = alert_time
    try:
        result = run_siem_test(
            tenant_id=tenant_id,
            host=entity_host,
            start=when - timedelta(minutes=TEST_WINDOW_MINUTES),
            end=when + timedelta(minutes=TEST_WINDOW_MINUTES),
            event_ids=test.get("event_ids") or [],
            field=test.get("field"),
            value=test.get("value"),
            max_hits=TEST_MAX_HITS,
        )
    except Exception as exc:  # noqa: BLE001
        unanswerable(
            f"the log store could not be queried: {type(exc).__name__}",
            ROLE_SOURCES["siem"],
        )
        return

    if not result.get("available", True):
        unanswerable(
            str(result.get("reason") or "the log store was unavailable"),
            ROLE_SOURCES["siem"],
        )
        return

    ref = f"E{len(state['evidence']) + 1}"
    state["evidence"].append({
        "ref": ref,
        "kind": "siem",
        "subject": test.get("question", "")[:200],
        # The evidence line, not a label. `ANSWER_CHARS` rather than the 400
        # used for prose elsewhere: this field carries up to five rendered
        # events and 400 clipped it to one truncated line, which is what the
        # verdict model was shown when it said the tests "do not establish
        # what those records say".
        "summary": str(result.get("summary") or "")[:ANSWER_CHARS],
    })
    test["status"] = "answered"
    test["answer"] = str(result.get("summary") or "")[:ANSWER_CHARS]
    test["matched"] = result.get("matched")
    test["complete"] = result.get("complete")
    test["evidence_refs"] = [ref]
    test["searched"] = ROLE_SOURCES["siem"]
    state["tests_run"] += 1


def _stage_playbook(
    state: dict[str, Any],
    round_: dict[str, Any],
    emit: Callable[[], None],
    playbook_questions: Sequence[str],
    hypotheses: Sequence[Mapping[str, Any]],
) -> None:
    """The playbook's own questions, marked against what this round found.

    Deterministic and deliberately shallow: it records which playbook questions
    this round's tests actually bear on, so a playbook question nobody touched
    is visible as untouched rather than quietly dropped.
    """
    stage = _find_stage(round_, "playbook")
    stage["status"] = "running"
    emit()
    began = _now_ms()

    answered_text = " ".join(
        str(t.get("question", "")) + " " + str(t.get("answer", ""))
        for h in hypotheses for t in (h.get("tests") or [])
    ).lower()

    rows = []
    for question in list(playbook_questions)[:12]:
        words = {w for w in re.findall(r"[a-z]{5,}", question.lower())}
        touched = bool(words) and len(words & set(re.findall(r"[a-z]{5,}", answered_text))) >= 2
        rows.append({"question": question[:300], "touched": touched})

    stage["questions"] = rows
    stage["touched"] = sum(1 for r in rows if r["touched"])
    stage["status"] = "complete" if rows else "empty"
    if not rows:
        stage["reason"] = "no playbook question applies to this alert"
    stage["duration_ms"] = _now_ms() - began
    emit()


def _stage_verdict(
    state: dict[str, Any],
    round_: dict[str, Any],
    call_model: Callable[[str, str], tuple[Any | None, str]],
    emit: Callable[[], None],
    *,
    hypotheses: Sequence[Mapping[str, Any]],
    alert_digest: str,
) -> dict[str, Any]:
    stage = _find_stage(round_, "verdict")
    stage["status"] = "running"
    emit()
    began = _now_ms()

    if not hypotheses:
        stage["status"] = "skipped"
        stage["reason"] = "there were no hypotheses to score"
        stage["duration_ms"] = _now_ms() - began
        emit()
        return {}

    parsed, raw = call_model(VERDICT_SYSTEM, _verdict_prompt(hypotheses, state))
    state["model_calls"] += 1
    stage["duration_ms"] = _now_ms() - began

    if not isinstance(parsed, Mapping):
        stage["status"] = "failed"
        stage["reason"] = "the model did not return a usable verdict"
        stage["raw_excerpt"] = (raw or "")[:400]
        emit()
        return {}

    verdict = str(parsed.get("verdict") or "").strip().lower()
    if verdict not in ("benign", "suspicious", "malicious", "inconclusive"):
        verdict = "inconclusive"

    scores = [
        {
            "hypothesis": str(s.get("hypothesis") or "")[:8],
            "score": str(s.get("score") or "untested").strip().lower(),
            "because": str(s.get("because") or "")[:400],
        }
        for s in (parsed.get("scores") or [])
        if isinstance(s, Mapping)
    ]
    gaps = [str(g)[:300] for g in (parsed.get("gaps") or []) if str(g).strip()][:10]

    stage["scores"] = scores
    stage["verdict"] = verdict
    stage["confidence"] = str(parsed.get("confidence") or "low").strip().lower()
    stage["reasoning"] = str(parsed.get("reasoning") or "")[:1200]
    stage["gaps"] = gaps
    stage["another_round"] = bool(parsed.get("another_round"))
    stage["next_test"] = (
        str(parsed.get("next_test"))[:300] if parsed.get("next_test") else None
    )
    stage["status"] = "complete"

    state["verdict"] = verdict
    state["confidence"] = stage["confidence"]
    for gap in gaps:
        if gap not in state["gaps"]:
            state["gaps"].append(gap)

    # A request for another round with no test named is not a reason, and the
    # prompt says so; holding the loop to it here means a vague "more analysis
    # would help" cannot cost a second pair of model calls.
    if stage["another_round"] and not stage["next_test"]:
        stage["another_round"] = False
        stage["round_refused"] = (
            "another round was asked for without naming a test that would "
            "change the answer"
        )

    emit()
    return stage


def _verdict_prompt(
    hypotheses: Sequence[Mapping[str, Any]], state: Mapping[str, Any]
) -> str:
    lines = ["=== HYPOTHESES ==="]
    for h in hypotheses:
        lines.append(f"{h['id']} ({h['stance']}): {h['statement']}")
    lines.append("")
    lines.append("=== TEST RESULTS ===")
    any_test = False
    for h in hypotheses:
        for t in h.get("tests") or []:
            any_test = True
            if t.get("status") == "answered":
                lines.append(
                    f"[{t['id']}] for {t['hypothesis']} — {t['question']}\n"
                    f"    ANSWERED: {t.get('answer')}"
                )
            else:
                lines.append(
                    f"[{t['id']}] for {t['hypothesis']} — {t['question']}\n"
                    f"    NOT ANSWERED: {t.get('reason')}\n"
                    f"    searched: {t.get('searched') or 'nothing was searched'}"
                )
    if not any_test:
        lines.append("No test was run in this round.")
    lines.append("")
    lines.append(
        "A test that was NOT answered is not evidence of absence. Treat it as "
        "a gap, and say so."
    )
    if state.get("evidence"):
        lines.append("")
        lines.append("=== EVIDENCE COLLECTED ===")
        for e in list(state["evidence"])[:30]:
            lines.append(f"{e['ref']} ({e['kind']}): {e['subject']} — {e['summary']}")
    return "\n".join(lines)


# ── the seams, bound to the real world ───────────────────────────────────────


def _default_call_model(system: str, user: str) -> tuple[Any | None, str]:
    from app.services import ai_completion

    return ai_completion.complete_json(
        system, user,
        purpose="alert_analysis_manual",
        scope="analysis_loop",
        max_tokens=2048,
    )


def _default_siem_test(
    *,
    tenant_id: str,
    host: str,
    start: datetime,
    end: datetime,
    event_ids: Sequence[int],
    field: str | None,
    value: str | None,
    max_hits: int,
) -> dict[str, Any]:
    """One test, run against this tenant's log store.

    The tenant pin is a `filter`, not a `should`, for the reason
    `alert_log_context_service.build_query` gives: a query that can return
    another tenant's logs when the entity clause happens to match is not pinned
    at all.
    """
    from app.services import opensearch_client as osc
    from app.services import opensearch_tenants
    from app.config import get_settings
    from app.services.alert_log_context_service import HOST_FIELDS

    # The integration *is* the settings object for that tenant's cluster —
    # same contract `alert_log_context_service` relies on. There is no shared
    # default behind it: a tenant with nothing configured gets None, and this
    # test is unanswerable rather than answered from somebody else's logs.
    integration = opensearch_tenants.integration_for(tenant_id, settings=get_settings())
    if integration is None or not integration.configured:
        return {
            "available": False,
            "reason": opensearch_tenants.unavailable_reason(tenant_id),
        }

    must: list[dict[str, Any]] = []
    if event_ids:
        must.append({"terms": {"data.win.system.eventID": [str(e) for e in event_ids]}})
    if field and value:
        must.append({"match_phrase": {field: value}})
    elif value:
        must.append({"query_string": {"query": f'"{value}"', "default_operator": "AND"}})

    host_clauses = [{"term": {name: host}} for name in HOST_FIELDS]
    timestamp_field = integration.opensearch_timestamp_field
    filters: list[dict[str, Any]] = [{
        "range": {
            timestamp_field: {
                "gte": start.astimezone(timezone.utc).isoformat(),
                "lte": end.astimezone(timezone.utc).isoformat(),
                "format": "strict_date_optional_time",
            }
        }
    }]
    tenant_field = integration.opensearch_tenant_field
    tenant_values = list(integration.opensearch_tenant_value_list or ())
    if tenant_field and tenant_values:
        filters.append({"terms": {tenant_field: tenant_values}})

    query: dict[str, Any] = {
        "bool": {
            "filter": filters,
            "must": must,
            "should": host_clauses,
            "minimum_should_match": 1,
        }
    }

    with osc.OpenSearchClient(settings=integration) as client:
        indices = client.concrete_indices(integration.opensearch_index_pattern)
        if not indices:
            return {"available": False, "reason": "no index matched the pattern"}
        result = client.search_all(
            indices=indices,
            query=query,
            sort=[{timestamp_field: "desc"}, {"_id": "asc"}],
            max_hits=max_hits,
            # Asked for, so the answer can say whether this is the population
            # or a sample. A test that reports "12 events" from a capped read
            # is a bounded read quoted as a total.
            track_total=10_000,
        )

    coverage = result.coverage
    sample = [_summarise_hit(hit) for hit in result.hits[:SAMPLE_EVENTS]]
    sample = [line for line in sample if line]

    # **The count is not the answer.** The first live run returned only
    # `coverage.describe()`, and the verdict model — correctly — refused to
    # treat "2 events matched" as evidence about whether a key was recreated,
    # scoring every hypothesis `untested` while the tests were marked
    # `answered`. A test that asks what happened has to come back with what
    # the events say.
    body = (
        f"{coverage.describe()} in the {TEST_WINDOW_MINUTES * 2}-minute window "
        f"around the alert on this host."
    )
    if sample:
        body += "\n" + "\n".join(f"  · {line}" for line in sample)
        if coverage.matched and coverage.matched > len(sample):
            body += f"\n  (showing {len(sample)} of {coverage.matched})"
    elif coverage.matched == 0:
        body += " No event matched, so this question has a negative answer rather than no answer."

    return {
        "available": True,
        "matched": coverage.matched,
        "complete": coverage.complete,
        "summary": body,
    }


#: What is worth printing from a hit, narrowest first. Read off real documents
#: on 2026-12-28 rather than guessed: `rule.description` is the human sentence
#: Wazuh already wrote, and `data.win.eventdata.*` is where Sysmon's detail
#: lives. A path that is absent is skipped, never rendered as empty.
_HIT_FIELDS: tuple[str, ...] = (
    "@timestamp",
    "rule.description",
    "data.win.system.eventID",
    "data.win.eventdata.image",
    "data.win.eventdata.targetObject",
    "data.win.eventdata.details",
    "data.win.eventdata.commandLine",
    "data.win.eventdata.parentImage",
    "data.win.eventdata.user",
    "data.win.eventdata.targetUserName",
    "data.win.eventdata.hashes",
)


def _dotted(source: Mapping[str, Any], path: str) -> Any:
    """A dotted path out of a hit's `_source`, flat or nested."""
    if path in source:
        return source[path]
    node: Any = source
    for part in path.split("."):
        if not isinstance(node, Mapping) or part not in node:
            return None
        node = node[part]
    return node


def _summarise_hit(hit: Mapping[str, Any]) -> str:
    """One event as a line, or "" when it carries none of the fields.

    Values are truncated per field rather than per line, so a long command
    line cannot push the rule description off the end — the thing a reader
    needs most is the thing a naive truncation loses first.
    """
    source = hit.get("_source") or {}
    parts: list[str] = []
    for path in _HIT_FIELDS:
        value = _dotted(source, path)
        if value in (None, "", [], {}):
            continue
        name = path.rsplit(".", 1)[-1]
        parts.append(f"{name}={str(value)[:160]}")
    return " ".join(parts)


def digest(state: Mapping[str, Any] | None) -> str:
    """The loop's findings, for the prompt that writes the report.

    Returns "" when there is nothing to say, so the caller can join it
    unconditionally. What goes in is what the report must not contradict: the
    hypotheses that were considered, what each test actually established, and
    — at least as important — which tests could not be run and what was
    searched when they could not.

    The last part is the reason this is not just the verdict. A report handed
    "verdict: benign" writes a confident paragraph; a report handed "the
    authorisation question could not be asked because no asset inventory is
    configured" has to say so, which is the difference between a conclusion
    and an auditable one.
    """
    if not state or not state.get("rounds"):
        return ""

    lines: list[str] = ["=== THE ANALYSIS LOOP'S WORKING ==="]
    for round_ in state["rounds"]:
        lines.append(f"-- Round {round_.get('ordinal')} --")
        for stage in round_.get("stages") or []:
            key = stage.get("key")
            if key == "hypotheses":
                for h in stage.get("hypotheses") or []:
                    lines.append(f"{h['id']} ({h['stance']}): {h['statement']}")
                if stage.get("single_stance"):
                    lines.append(
                        "NOTE: only "
                        f"{stage['single_stance']} explanations were proposed; no "
                        "competing account of the same observation was tested."
                    )
            elif key == "testing":
                for t in stage.get("tests") or []:
                    if t.get("status") == "answered":
                        lines.append(
                            f"[{t['id']}] {t['question']}\n    FOUND: {t.get('answer')}"
                        )
                    else:
                        lines.append(
                            f"[{t['id']}] {t['question']}\n"
                            f"    COULD NOT BE ANSWERED: {t.get('reason')}\n"
                            f"    searched: {t.get('searched') or 'nothing'}"
                        )
            elif key == "verdict" and stage.get("status") == "complete":
                for s in stage.get("scores") or []:
                    lines.append(
                        f"{s['hypothesis']} scored {s['score']}: {s['because']}"
                    )
                lines.append(
                    f"Round verdict: {stage.get('verdict')} "
                    f"(confidence {stage.get('confidence')}) — {stage.get('reasoning')}"
                )

    if state.get("gaps"):
        lines.append("")
        lines.append("Gaps the loop could not close:")
        for gap in state["gaps"]:
            lines.append(f"- {gap}")

    lines.append("")
    lines.append(
        "This is the working, not the answer. Where a test could not be run, "
        "say what was not established rather than writing as though it was. Do "
        "not present an untested hypothesis as refuted."
    )
    return "\n".join(lines)
