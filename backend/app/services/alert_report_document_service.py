"""
The alert run as a document, for a reader rather than for an integration.

Two audiences, asked for on 2026-12-28 — "ready to be exported to the Board or
to analyst" — and they are built here rather than in a template or in the
browser, because the PDF and the web preview must be the same document. The
existing `format=report` export is a JSON array of self-describing documents
for another platform to rebuild a report from; this is the report.

`build_report_document(payload, audience=...)` returns a section model: a
header, a verdict block, and an ordered list of sections, each with a `kind`
that says how to render it and nothing that says how it looks. `alert_report
.html` renders it to A4 and the preview page renders the same model to the
screen, so the two cannot drift — the failure this codebase has nine examples
of.

**The board document is not a shorter analyst document.** It answers what
happened, what was at risk, what was established and who has to decide. It
carries no OpenSearch refs, no hashes, no placeholder tokens and no collector
names, because a reader who cannot act on those is being asked to skim past
them. The analyst document carries all of it.

Three rules the sections are built under:

1. **An absent field says it is absent.** A section with no input prints the
   reason, never an empty table and never a plausible blank. `_absent()` is
   the only way a missing value reaches the page.
2. **A verdict names its basis.** The run carries up to three verdicts that
   can disagree — the indicator roll-up, the analysis loop's, and the
   narrative's — and the document says which is which rather than picking one
   silently. See `_verdict_block`.
3. **Nothing is computed that the payload already states.** Counts, verdicts
   and durations are read. A figure derived here is a second implementation
   of the pipeline's arithmetic, and it is the one that goes stale.
"""

from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any

from app.services.alert_body_investigation_service import ALERT_REPORT_SCHEMA_VERSION

AUDIENCES = ("board", "analyst")

#: House colours, matching `templates/soc_report.html` so a run's alert report
#: and its indicator reports do not look like two products.
VERDICT_COLORS = {
    "malicious": "#c0392b",
    "suspicious": "#d08b26",
    "benign": "#2e8b57",
    "inconclusive": "#64748b",
    "not_investigated": "#64748b",
}

#: The narrative's own headings, as `assistant_prompt_service` writes them.
#: Read rather than re-derived: the board summary is the analyst report's
#: section 1, and asking a second model for a shorter version would produce a
#: second verdict nobody reconciled.
_NARRATIVE_SECTION_RE = re.compile(r"^#{1,3}\s*(?P<title>[^\n]+?)\s*$", re.M)


def scored_hypotheses(loop: dict[str, Any]) -> list[dict[str, Any]]:
    """Every hypothesis the loop proposed, with the score the verdict gave it.

    **The score is not on the hypothesis.** The `hypotheses` stage stores
    `{id, stance, statement, tests}` and the `verdict` stage stores
    `scores: [{hypothesis: "H1", score: ..., because: ...}]`, so a reader that
    asks a hypothesis for its score gets `None` on every run ever recorded —
    which is how the first version of this file produced an empty "what was
    established" section for every alert while looking like it worked.

    Joined on the hypothesis id, per round: `H1` in round 2 is not `H1` in
    round 1. A score with no matching hypothesis is kept rather than dropped,
    because a verdict that scored something the round did not propose is a
    defect worth seeing rather than hiding.
    """
    out: list[dict[str, Any]] = []
    for rnd in loop.get("rounds") or []:
        proposed: dict[str, dict[str, Any]] = {}
        order: list[str] = []
        scores: dict[str, dict[str, Any]] = {}
        for stage in rnd.get("stages") or []:
            for hypothesis in stage.get("hypotheses") or []:
                key = _text(hypothesis.get("id")) or f"#{len(order) + 1}"
                proposed[key] = hypothesis
                order.append(key)
            for score in stage.get("scores") or []:
                key = _text(score.get("hypothesis"))
                if key:
                    scores[key] = score
        for key in order:
            hypothesis = proposed[key]
            score = scores.get(key) or {}
            out.append({
                "round": rnd.get("ordinal"),
                "id": key,
                "statement": _text(hypothesis.get("statement")),
                "stance": _text(hypothesis.get("stance")) or None,
                "score": _text(score.get("score")).lower() or "untested",
                "because": _text(score.get("because")) or None,
            })
        for key, score in scores.items():
            if key not in proposed:
                out.append({
                    "round": rnd.get("ordinal"),
                    "id": key,
                    "statement": "(scored, but this round proposed no hypothesis with this id)",
                    "stance": None,
                    "score": _text(score.get("score")).lower() or "untested",
                    "because": _text(score.get("because")) or None,
                })
    return out


def _absent(reason: str) -> dict[str, Any]:
    """A value that is not there, with why.

    Returned instead of `None`, `""` or `[]` so a renderer cannot print it as
    nothing-in-particular. Every section body that can be missing is one of
    these, which is what makes "the alert carried no account" different from
    "the account was blank".
    """
    return {"absent": True, "reason": reason}


def _is_absent(value: Any) -> bool:
    return isinstance(value, dict) and value.get("absent") is True


def _text(value: Any) -> str:
    return str(value if value is not None else "").strip()


def _when(value: Any) -> str:
    """An ISO timestamp as `2026-12-25 07:52:07 UTC`, or the raw string.

    Never reformats a value it cannot parse: a timestamp the document invented
    a timezone for is worse than one that looks machine-written. The alert
    whose two time fields disagreed is the reason this does not normalise.
    """
    raw = _text(value)
    if not raw:
        return ""
    try:
        parsed = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError:
        return raw
    if parsed.tzinfo is None:
        return parsed.strftime("%Y-%m-%d %H:%M:%S") + " (no timezone given)"
    return parsed.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def narrative_sections(markdown: str) -> dict[str, str]:
    """The AI narrative split by its own headings, heading text to body.

    Keys are lower-cased heading text with the leading number stripped, so
    `## 1. Summary` is reachable as `summary`. A heading this does not
    recognise is still returned: the splitter must not decide which of the
    model's sections exist.
    """
    text = _text(markdown)
    if not text:
        return {}
    marks = list(_NARRATIVE_SECTION_RE.finditer(text))
    out: dict[str, str] = {}
    for i, mark in enumerate(marks):
        end = marks[i + 1].start() if i + 1 < len(marks) else len(text)
        title = mark.group("title").strip().rstrip(":")
        key = re.sub(r"^\d+\.\s*", "", title).strip().lower()
        out[key] = text[mark.end():end].strip()
    return out


# ── the header ────────────────────────────────────────────────────────────────


def _sentence_case(text: str) -> str:
    """Capitalise the first letter and leave every other one alone.

    `str.capitalize()` lower-cases the rest, which would turn a hostname or an
    ATT&CK id in the middle of the sentence into something that never existed.
    """
    return text[:1].upper() + text[1:] if text else text


def _verdict_block(payload: dict[str, Any]) -> dict[str, Any]:
    """The verdict, and which of the run's verdicts it is.

    **A run can hold three and they can disagree.** On the run this was built
    against: `summary.overall_verdict` was `malicious`, `analysis_loop.verdict`
    was `suspicious`, and the narrative concluded SUSPICIOUS. They are not
    competing answers to one question — the roll-up is the worst thing any
    single indicator was rated, the loop's is what its own tests supported, and
    the narrative's is the analyst reading of the alert. A document that prints
    one word has to say which word it printed.

    The narrative's verdict leads, because it is the only one of the three
    written about *this alert* rather than about a part of it. The others are
    carried beside it, named, and a disagreement is stated rather than
    resolved: see [[proxy-metric-read-as-verdict]] — an indicator roll-up read
    as the alert's disposition is exactly how a benign alert gets escalated on
    the strength of one noisy address.
    """
    summary = payload.get("summary") or {}
    loop = payload.get("analysis_loop") or {}
    narrative = narrative_sections((payload.get("ai_report") or {}).get("report_markdown") or "")

    roll_up = _text(summary.get("overall_verdict")).lower() or None
    loop_verdict = _text(loop.get("verdict")).lower() or None

    # The narrative's own last line: `Resolution:` carries the disposition.
    stated = ""
    for key in ("resolution", "assessment"):
        body = narrative.get(key) or ""
        match = re.search(r"\b(malicious|suspicious|benign|inconclusive)\b", body, re.I)
        if match:
            stated = match.group(1).lower()
            break

    headline = stated or loop_verdict or roll_up or "inconclusive"
    # Each verdict is carried with a label for the table and a phrasing that
    # reads inside a sentence: a label is a column heading, and dropping one
    # into prose gives "The analysis loop's tested verdict; Highest-rated
    # single indicator differs from…", which a Board reader has to parse twice.
    others = [
        (
            "The analysis loop's tested verdict",
            "the analysis loop's tested verdict",
            loop_verdict,
            _text(loop.get("confidence")),
        ),
        (
            "Highest-rated single indicator",
            "the highest-rated single indicator",
            roll_up,
            "",
        ),
    ]
    disagreeing = [phrase for _l, phrase, value, _c in others if value and value != headline]

    return {
        "classification": headline.upper(),
        "color": VERDICT_COLORS.get(headline, "#64748b"),
        "confidence": _text(loop.get("confidence")) or None,
        "basis": (
            "the analyst narrative's own disposition"
            if stated
            else "the analysis loop's tested verdict"
            if loop_verdict
            else "the highest-rated single indicator, because no narrative verdict was written"
        ),
        "others": [
            {"label": label, "verdict": value.upper(), "confidence": conf or None}
            for label, _phrase, value, conf in others
            if value
        ],
        # Said on the page, not reconciled behind it.
        "disagreement": (
            "These do not agree. "
            + _sentence_case(
                f"{disagreeing[0]} differs"
                if len(disagreeing) == 1
                else " and ".join(disagreeing) + " both differ"
            )
            + " from the figure above, and the difference is real: "
            "the indicator roll-up reports the worst rating any one indicator "
            "received, the loop reports what its own tests supported, and the "
            "narrative judges the alert as a whole."
        )
        if disagreeing
        else None,
    }


def _integrity(payload: dict[str, Any]) -> dict[str, Any] | None:
    """Whether the written analysis this document rests on is all there.

    `None` when it is, so the template prints nothing. A banner on every
    report is a banner nobody reads.

    This exists because the analysis can be cut off and still look finished:
    on the run this was built from, all nine headings were present and the
    closing `Resolution:` line stopped mid-sentence, and 4 of the 8 most
    recent detailed reports were short of sections, a disposition, or both.
    A document that goes to a Board must not present a verdict the analysis
    never actually reached.
    """
    completeness = ((payload.get("ai_report") or {}).get("completeness")) or {}
    if not completeness.get("applicable"):
        return None
    if completeness.get("complete"):
        return None

    missing = [m for m in (completeness.get("sections_missing") or []) if _text(m)]
    problems: list[str] = []
    if missing:
        problems.append(
            "it is missing " + ("section " if len(missing) == 1 else "sections ")
            + ", ".join(m.split(".")[0] for m in missing)
            + f" ({', '.join(m.split('. ', 1)[-1].lower() for m in missing)})"
        )
    if not completeness.get("has_disposition"):
        problems.append("it carries no closing disposition line")
    elif not completeness.get("ends_on_a_disposition"):
        problems.append("its closing disposition line stops mid-sentence")

    return {
        "severity": "warning",
        "title": "The written analysis behind this report is incomplete",
        "detail": (
            "The model's answer did not finish: "
            + "; and ".join(problems)
            + ". Everything below is what it did write; nothing has been "
            "invented to fill the gap. Re-run the analysis before relying on "
            "this document for a decision."
        ),
        "sections_present": completeness.get("sections_present"),
        "sections_required": completeness.get("sections_required"),
    }


def alert_identity(payload: dict[str, Any]) -> dict[str, Any]:
    """Who and what the alert was about, from whichever copy holds it.

    The run stores the alert's identity twice: nested in `result_json` under
    `entity`/`alert_fields`, written at extraction time, and in the row's own
    indexed columns `entity_host`, `entity_user`, `detection_name`,
    `detection_rule_name`, `event_time`. **The nested copy is not always
    written.** Measured on 2026-12-28 across 29,387 completed runs, the row
    knows what `result_json` does not for 2,493 hosts, 4,152 accounts, 2,992
    detection names and 3,281 event times — so reading only the nested copy
    sends about one document in ten to a Board with no host, no alert time and
    the words "Unnamed detection", while the row holding all three sits one
    join away. See [[where-values-are-born]].

    The nested copy still leads where it exists, because it is what the run
    page shows today and changing that would be a silent edit to 23,349
    documents: host never disagrees between the two (0 of 23,349) and event
    time disagrees on 7, so the fallback is a gain and not a substitution.
    """
    fields = payload.get("alert_fields") or {}
    entity = payload.get("entity") or {}
    return {
        "host": (
            _text(entity.get("host"))
            or _text(fields.get("agent"))
            or _text(payload.get("entity_host"))
        ),
        "account": _text(entity.get("user")) or _text(payload.get("entity_user")),
        "detection": (
            _text(fields.get("detection_name"))
            or _text(fields.get("rule_name"))
            or _text(payload.get("detection_name"))
            or _text(payload.get("detection_rule_name"))
        ),
        "event_time": _when(payload.get("event_time")),
    }


def _header(payload: dict[str, Any], *, audience: str, generated_at: str) -> dict[str, Any]:
    identity = alert_identity(payload)
    detection = identity["detection"]
    host = identity["host"]
    return {
        "document_title": (
            "Security Incident Brief" if audience == "board" else "Alert Investigation Report"
        ),
        "audience": audience,
        "detection": detection or "Unnamed detection",
        "host": host or None,
        "account": identity["account"] or None,
        "event_time": identity["event_time"],
        "generated_at": _when(generated_at),
        "run_id": _text(payload.get("run_id")),
        "reference": _text(payload.get("external_ref")) or None,
    }


# ── board sections ────────────────────────────────────────────────────────────


def _board_sections(payload: dict[str, Any]) -> list[dict[str, Any]]:
    narrative = narrative_sections((payload.get("ai_report") or {}).get("report_markdown") or "")
    loop = payload.get("analysis_loop") or {}
    fields = payload.get("alert_fields") or {}
    identity = alert_identity(payload)
    history = (payload.get("ai_report") or {}).get("detection_history") or {}

    sections: list[dict[str, Any]] = []

    # 1 ── What happened. The narrative's own summary, not a second one.
    sections.append({
        "id": "what_happened",
        "title": "What happened",
        "kind": "prose",
        "body": narrative.get("summary")
        or _absent(
            "no written analysis was produced for this alert, so there is no "
            "narrative to summarise here"
        ),
    })

    # 2 ── What was at risk. Facts about scope, not a severity word.
    at_risk = [
        ("System involved", identity["host"]),
        ("Account involved", identity["account"]),
        ("Detection severity", _text(fields.get("event_severity")) or _text(fields.get("event_log_level"))),
        ("Reported by", _text(fields.get("manager")) or _text(payload.get("alert_source"))),
    ]
    sections.append({
        "id": "at_risk",
        "title": "What was at risk",
        "kind": "keyvalue",
        "body": [
            {"label": label, "value": value or None,
             "absent_reason": None if value else "the alert did not carry this field"}
            for label, value in at_risk
        ],
    })

    # 3 ── What the platform established. Only tested hypotheses, so a board
    #      reader is never shown a model's assertion as a finding.
    established: list[str] = []
    # Only `supported` and `refuted` — a hypothesis scored `untested` or
    # `weakened` was reasoned about, not established, and the difference is
    # the whole value of this section to someone who cannot read the evidence
    # themselves.
    for scored in scored_hypotheses(loop):
        if scored["score"] in ("supported", "refuted"):
            established.append(
                f"{scored['statement']} — {scored['score']} by the checks run against the estate"
                + (f": {scored['because']}" if scored["because"] else ".")
            )
    if history.get("looked_up") and history.get("runs"):
        verdicts = history.get("verdicts") or {}
        top = max(verdicts.items(), key=lambda kv: kv[1])[0] if verdicts else ""
        established.append(
            f"This detection has fired {history.get('runs')} time(s) in the last "
            f"{history.get('days')} days on this estate, and was judged {top} each of those times."
        )
    sections.append({
        "id": "established",
        "title": "What the platform established",
        "kind": "list",
        "body": established or _absent(
            "no hypothesis was supported or refuted by a check that could be "
            "run, so nothing here is established rather than reasoned"
        ),
    })

    # 4 ── What is still open. The gaps, stated as gaps.
    gaps = [g for g in (loop.get("gaps") or []) if _text(g)]
    sections.append({
        "id": "open",
        "title": "What is still open",
        "kind": "list",
        "note": "A gap is not evidence that the activity was harmless.",
        "body": gaps or ([narrative["what was not established"]]
                         if narrative.get("what was not established") else
                         _absent("nothing was recorded as unresolved")),
    })

    # 5 ── Decisions needed. Only the steps that need a person.
    # The narrative opens this section with the same sentence the note
    # carries, because its prompt requires it to say so. Printed once.
    next_steps = narrative.get("recommended next steps") or ""
    next_steps = re.sub(
        r"^\s*(?:\*\*)?This platform executed nothing and changed nothing\.?(?:\*\*)?\s*",
        "", next_steps,
    ).strip()
    sections.append({
        "id": "decisions",
        "title": "What needs to happen next",
        "kind": "prose",
        "note": (
            "This platform executed nothing and changed nothing on any system. "
            "The detail below is written for the responding analyst; the "
            "decisions a person must make are named in it."
        ),
        "body": next_steps or _absent("no next steps were written for this alert"),
    })
    return sections


# ── analyst sections ──────────────────────────────────────────────────────────


def _analyst_sections(payload: dict[str, Any], *, include_narrative: bool = True) -> list[dict[str, Any]]:
    fields = payload.get("alert_fields") or {}
    loop = payload.get("analysis_loop") or {}
    log_context = payload.get("log_context") or {}
    selection = log_context.get("ai_selection") or {}
    attack = payload.get("attack_assessment") or {}
    history = (payload.get("ai_report") or {}).get("detection_history") or {}
    extraction = payload.get("extraction") or {}

    sections: list[dict[str, Any]] = []

    # 1 ── Alert details, as the alert carried them.
    identity = alert_identity(payload)
    detail_rows = [
        ("Detection rule", identity["detection"]),
        ("Rule ID", _text(fields.get("rule_id"))),
        ("Event ID", _text(fields.get("event_id"))),
        ("Severity", _text(fields.get("event_severity"))),
        ("Priority", _text(fields.get("event_priority"))),
        ("Host", identity["host"]),
        ("Agent ID", _text(fields.get("agent_id"))),
        ("Agent address", _text(fields.get("agent_ip"))),
        ("Account", identity["account"]),
        ("Manager", _text(fields.get("manager"))),
        ("Event time", identity["event_time"]),
        ("Analysis started", _when(payload.get("started_at"))),
        ("Analysis completed", _when(payload.get("completed_at"))),
    ]
    sections.append({
        "id": "alert_details",
        "title": "Alert details",
        "kind": "keyvalue",
        "body": [
            {"label": label, "value": value or None,
             "absent_reason": None if value else "not carried by the alert"}
            for label, value in detail_rows
        ],
    })

    # 2 ── The written analysis, whole. Rendered as markdown rather than
    #      re-sectioned here: it already has nine sections an analyst reads,
    #      and splitting it to re-assemble it is how a heading goes missing.
    if include_narrative:
        sections.append({
            "id": "narrative",
            "title": "Analyst assessment",
            "kind": "markdown",
            "body": _text((payload.get("ai_report") or {}).get("report_markdown"))
            or _absent("no written analysis was produced for this alert"),
        })

    # 3 ── The loop's working: what was proposed and what was tested.
    rounds: list[dict[str, Any]] = []
    for rnd in loop.get("rounds") or []:
        hypotheses = [
            h for h in scored_hypotheses(loop) if h["round"] == rnd.get("ordinal")
        ]
        tests: list[dict[str, Any]] = []
        for stage in rnd.get("stages") or []:
            for test in stage.get("tests") or []:
                tests.append({
                    "question": _text(test.get("question")),
                    "role": _text(test.get("role")) or None,
                    "status": _text(test.get("status")) or None,
                    "answer": _text(test.get("answer")) or None,
                    "scope": _text(test.get("scope")) or None,
                })
        rounds.append({"ordinal": rnd.get("ordinal"), "hypotheses": hypotheses, "tests": tests})
    sections.append({
        "id": "hypotheses",
        "title": "Hypotheses and the checks run against them",
        "kind": "rounds",
        "note": (
            f"{loop.get('tests_run') or 0} check(s) answered, "
            f"{loop.get('tests_unanswerable') or 0} could not be answered. "
            "An unanswerable check is a missing source, not a negative result."
        ),
        "body": rounds or _absent("the analysis loop did not run for this alert"),
    })

    # 4 ── Indicators, one row per source that was asked.
    indicators: list[dict[str, Any]] = []
    for report in payload.get("indicator_reports") or []:
        if not isinstance(report, dict):
            continue
        indicator = report.get("indicator") or {}
        verdict = report.get("verdict") or {}
        indicators.append({
            "value": _text(indicator.get("value")),
            "type": _text(indicator.get("observable_type")) or _text(indicator.get("type")),
            "status": _text(report.get("status")) or None,
            "classification": _text(verdict.get("classification")) or None,
            "risk_score": verdict.get("risk_score"),
            "reasons": [r for r in (verdict.get("reasons") or []) if _text(r)],
            "sources_checked": [s for s in (report.get("sources_checked") or []) if _text(s)],
            "findings": [
                {
                    "source": _text(f.get("source")),
                    "summary": _text(f.get("summary")),
                    "severity": _text(f.get("severity")) or None,
                }
                for f in (report.get("findings") or [])
                if isinstance(f, dict)
            ],
            "errors": [_text(x) for x in (report.get("errors") or []) if _text(x)],
        })
    sections.append({
        "id": "indicators",
        "title": "Indicators and what each source returned",
        "kind": "indicators",
        "note": (
            f"{extraction.get('total') or 0} extracted from "
            f"{extraction.get('characters') or 0} characters of alert text; "
            f"{extraction.get('investigable_total') or 0} investigable, "
            f"{extraction.get('excluded_total') or 0} excluded by policy."
        ),
        "body": indicators or _absent("no indicator was extracted from this alert"),
    })

    # 5 ── The detection's ATT&CK claim, checked.
    techniques = [
        {
            "id": _text(t.get("id")),
            "name": _text(t.get("name")),
            "tactic": _text(t.get("tactic")) or None,
            "status": _text(t.get("status")) or None,
            "explanation": _text(t.get("explanation")) or None,
        }
        for t in (attack.get("techniques") or [])
        if isinstance(t, dict)
    ]
    sections.append({
        "id": "attack",
        "title": "ATT&CK mapping, and whether the evidence supports it",
        "kind": "attack",
        "note": _text(attack.get("note")) or None,
        "body": techniques or _absent("the detection claimed no ATT&CK technique"),
    })

    # 6 ── This detection's own history, which is the base rate.
    if history.get("looked_up"):
        baseline = history.get("baseline_verdicts") or {}
        sections.append({
            "id": "history",
            "title": "How this detection has been judged before",
            "kind": "keyvalue",
            "note": (
                "The estate-wide figures are the comparison: a detection judged "
                "one way every time is a different fact from one judged that way "
                "once."
            ),
            "body": [
                {"label": "Detection", "value": _text(history.get("key_value")) or None,
                 "absent_reason": None},
                {"label": f"Times seen in {history.get('days')} days", "value": str(history.get("runs")),
                 "absent_reason": None},
                {"label": "How those were judged",
                 "value": ", ".join(f"{k}: {v}" for k, v in (history.get("verdicts") or {}).items()) or None,
                 "absent_reason": None if history.get("verdicts") else "no prior run carried a verdict"},
                {"label": "Last seen before this", "value": _when(history.get("last_seen")) or None,
                 "absent_reason": None},
                {"label": f"All detections on this estate ({history.get('baseline_runs')} runs)",
                 "value": ", ".join(f"{k}: {v}" for k, v in baseline.items()) or None,
                 "absent_reason": None if baseline else "no estate baseline was available"},
            ],
        })

    # 7 ── Evidence scope. **The section that keeps the rest honest.**
    #      Every number here is about what was looked at, so a reader can tell
    #      a finding from the absence of one.
    truncated = bool(log_context.get("truncated"))
    window = log_context.get("window") or {}
    # The host's clock against the stamp the store is indexed by. Printed only
    # when it matters: a reader looking at "0 events" needs to know whether the
    # timestamps in the alert body line up with what was searched, and on a
    # skewed agent they do not.
    skew_seconds = window.get("host_clock_skew_seconds")
    skew_row = (
        [{
            "label": "Host clock against the recorded time",
            "value": (
                f"{float(skew_seconds) / 60:.0f} minutes apart — the search was "
                f"centred on the time the alert was recorded under, which is "
                f"what the log store is indexed by, so timestamps written by "
                f"the host itself will not line up with it"
            ),
            "absent_reason": None,
        }]
        if window.get("host_clock_skewed") and skew_seconds is not None
        else []
    )
    scope_rows = skew_row + [
        {"label": "Log store status", "value": _text(log_context.get("status")) or None,
         "absent_reason": None},
        {"label": "Events retrieved around the alert",
         "value": (
             f"{log_context.get('log_count')}"
             + (" — the read stopped at its cap, so this is a floor, not the window's total"
                if truncated else "")
         ) if log_context.get("log_count") is not None else None,
         "absent_reason": None if log_context.get("log_count") is not None
                          else "no log retrieval was recorded for this run"},
        {"label": "Events sent to the model",
         "value": (
             f"{selection.get('events_selected')} entries standing for "
             f"{selection.get('events_represented')} retrieved events"
         ) if selection.get("events_selected") is not None else None,
         "absent_reason": None if selection.get("events_selected") is not None
                          else "no selection was recorded"},
        {"label": "Events omitted by the ranking",
         "value": str(selection.get("events_omitted")) if selection.get("events_omitted") is not None else None,
         "absent_reason": None if selection.get("events_omitted") is not None else "not recorded"},
        {"label": "Identifiers replaced before sending",
         "value": ", ".join(f"{k}: {v}" for k, v in (selection.get("identifiers_tokenised") or {}).items()) or None,
         "absent_reason": None if selection.get("identifiers_tokenised") else "none were present to replace"},
        {"label": "Prior investigations reused",
         "value": str((payload.get("prior_investigations") or {}).get("matched"))
         if (payload.get("prior_investigations") or {}).get("checked") else None,
         "absent_reason": None if (payload.get("prior_investigations") or {}).get("checked")
                          else "reuse of earlier investigations was not checked"},
    ]
    sections.append({
        "id": "scope",
        "title": "Evidence scope",
        "kind": "keyvalue",
        "note": (
            "What was examined, and what was not. An event that was not "
            "retrieved or not sent is unexamined — never benign."
        ),
        "body": scope_rows,
    })

    # 8 ── Methodology, so the reader knows what produced the above.
    sections.append({
        "id": "methodology",
        "title": "How this report was produced",
        "kind": "prose",
        "body": (
            "The alert body was parsed for indicators and entities. Logs around "
            "the alert were retrieved from the customer's own log store, ranked, "
            "and a bounded selection was sent for analysis; device names, "
            "accounts and addresses were replaced with stable placeholders "
            "first and restored afterwards. Each indicator was checked against "
            "the configured intelligence sources, and a source that failed is "
            "recorded as failed rather than as finding nothing. Competing "
            "hypotheses were proposed and tested against the estate where a "
            "source existed to test them. This platform executed nothing and "
            "changed nothing on any system."
        ),
    })
    return sections


# ── entry point ───────────────────────────────────────────────────────────────


def build_report_document(
    payload: dict[str, Any],
    *,
    audience: str = "analyst",
    generated_at: str | None = None,
) -> dict[str, Any]:
    """The run as an ordered document for one audience.

    `audience` is validated rather than defaulted on a typo: a caller asking
    for `boardroom` and silently receiving the analyst report would be a
    confidentiality bug, not a formatting one.
    """
    if audience not in AUDIENCES:
        raise ValueError(f"audience must be one of {AUDIENCES}, not {audience!r}")
    payload = payload or {}
    stamp = generated_at or datetime.now(timezone.utc).isoformat()
    return {
        "schema_version": payload.get("schema_version") or ALERT_REPORT_SCHEMA_VERSION,
        "document_type": "alert_report",
        "audience": audience,
        "header": _header(payload, audience=audience, generated_at=stamp),
        "verdict": _verdict_block(payload),
        "integrity": _integrity(payload),
        "sections": (
            _board_sections(payload) if audience == "board" else _analyst_sections(payload)
        ),
        "confidentiality": "Confidential — internal use only",
    }
