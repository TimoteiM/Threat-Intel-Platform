"""
The alert run as a document: what it must say, and what it must not invent.

Built against the shapes the pipeline really stores, which is the whole point —
the first version of the document service read `hypothesis["score"]` and got
`None` on every run ever recorded, because the score lives on the *verdict*
stage keyed by hypothesis id. That produced an empty "what was established"
section for every alert while every test and every rendering looked fine.
"""

from __future__ import annotations

import pytest

from app.services.alert_body_ai_service import REQUIRED_SECTIONS, report_completeness
from app.services.alert_report_document_service import (
    alert_identity,
    build_report_document,
    narrative_sections,
    scored_hypotheses,
)


def _loop() -> dict:
    """A loop shaped the way `alert_analysis_loop` stores one.

    Note where the scores are: on the verdict stage, not on the hypotheses.
    A fixture that put a `score` on the hypothesis would agree with the bug
    this file exists to stop coming back.
    """
    return {
        "status": "complete",
        "verdict": "suspicious",
        "confidence": "medium",
        "tests_run": 5,
        "tests_unanswerable": 2,
        "gaps": ["Approval records for the test were not available."],
        "rounds": [
            {
                "ordinal": 1,
                "stages": [
                    {
                        "key": "hypotheses",
                        "hypotheses": [
                            {"id": "H1", "stance": "benign", "statement": "An approved scan."},
                            {"id": "H2", "stance": "malicious", "statement": "An unauthorised probe."},
                        ],
                    },
                    {
                        "key": "testing",
                        "tests": [
                            {"question": "Was it approved?", "role": "assets",
                             "status": "unanswerable", "scope": "no asset inventory is configured"},
                            {"question": "Did it execute?", "role": "siem",
                             "status": "answered", "answer": "0 of 0 match in the window."},
                        ],
                    },
                    {
                        "key": "verdict",
                        "verdict": "suspicious",
                        "scores": [
                            {"hypothesis": "H1", "score": "untested",
                             "because": "approval records were never searched"},
                            {"hypothesis": "H2", "score": "supported",
                             "because": "no execution was found in process telemetry"},
                        ],
                    },
                ],
            }
        ],
    }


def _payload(**overrides) -> dict:
    payload = {
        "run_id": "11111111-2222-3333-4444-555555555555",
        "schema_version": "1.0",
        "event_time": "2026-12-25T07:52:07.658000+00:00",
        "started_at": "2026-12-25T08:00:00+00:00",
        "completed_at": "2026-12-25T08:02:00+00:00",
        "entity": {"host": "exprevpxy002", "user": None},
        "alert_fields": {
            "detection_name": "Shell Execution Of Process Located In Tmp Directory",
            "rule_name": "Shell Execution Of Process Located In Tmp Directory",
            "rule_id": "1002",
            "event_severity": "Info",
            "agent": "exprevpxy002",
        },
        "summary": {"overall_verdict": "malicious", "highest_risk_score": 85},
        "analysis_loop": _loop(),
        "ai_report": {
            "report_markdown": (
                "## 1. Summary\nA POST carrying an RCE payload was detected.\n\n"
                "## 7. Assessment\nSUSPICIOUS — medium confidence.\n\n"
                "## 9. Recommended next steps\nThis platform executed nothing and changed nothing.\n\n"
                "1. Obtain the backend response.\n\n"
                "## Resolution:\n\n**SUSPICIOUS — a payload reached the application.**\n"
            ),
            "detection_history": {
                "looked_up": True, "runs": 180, "days": 90,
                "verdicts": {"malicious": 180},
                "key_value": "1002 / Shell Execution",
            },
        },
        "log_context": {
            "status": "collected", "log_count": 500, "truncated": True,
            "ai_selection": {
                "events_selected": 6, "events_represented": 500, "events_omitted": 0,
                "identifiers_tokenised": {"IP": 1, "HOST": 2},
            },
        },
        "indicator_reports": [],
        "extraction": {"total": 3, "characters": 3696, "investigable_total": 2, "excluded_total": 0},
        "attack_assessment": {"techniques": [], "note": "No endpoint behaviour was available."},
        "prior_investigations": {"checked": True, "matched": 1},
    }
    payload.update(overrides)
    return payload


# ── the alert's identity ──────────────────────────────────────────────────────


def test_the_row_names_the_host_when_the_nested_copy_does_not():
    """**The second place the document looked was the only place it looked.**

    A run stores the alert's identity twice: nested under `entity`/
    `alert_fields` at extraction time, and in the row's own indexed columns.
    Measured on 2026-12-28, the nested copy is missing on 2,493 of 29,387
    completed runs whose row knows the host — so reading only the nested copy
    sends about one document in ten to a Board headed "Unnamed detection" with
    no host and no alert time, while the row holds all three.
    """
    payload = _payload(
        entity={},
        alert_fields={"rule_id": "1002", "event_severity": "Info"},
        event_time=None,
        entity_host="exprevpxy002",
        entity_user="svc-proxy",
        detection_name="Shell Execution Of Process Located In Tmp Directory",
        detection_rule_name="Shell Execution Of Process Located In Tmp Directory",
    )

    identity = alert_identity(payload)
    assert identity["host"] == "exprevpxy002"
    assert identity["account"] == "svc-proxy"
    assert identity["detection"] == "Shell Execution Of Process Located In Tmp Directory"

    for audience in ("board", "analyst"):
        header = build_report_document(payload, audience=audience)["header"]
        assert header["host"] == "exprevpxy002", audience
        assert header["detection"] != "Unnamed detection", audience
        assert header["account"] == "svc-proxy", audience


def test_the_board_brief_names_the_system_from_the_row_too():
    """The board document is the one that must not go out anonymous."""
    payload = _payload(
        entity={}, alert_fields={}, entity_host="exprevpxy002", entity_user="svc-proxy"
    )
    document = build_report_document(payload, audience="board")
    at_risk = next(s for s in document["sections"] if s["id"] == "at_risk")
    values = {row["label"]: row["value"] for row in at_risk["body"]}
    assert values["System involved"] == "exprevpxy002"
    assert values["Account involved"] == "svc-proxy"


def test_the_nested_copy_still_leads_where_both_are_present():
    """A fallback, not a substitution.

    23,349 completed runs carry the nested host and it never disagrees with the
    column; preferring the row would be a silent edit to all of them.
    """
    payload = _payload(entity={"host": "nested-host", "user": None}, entity_host="row-host")
    assert alert_identity(payload)["host"] == "nested-host"


def test_an_alert_that_named_nobody_is_not_given_a_name():
    """Neither copy holding a host must still read as absent."""
    payload = _payload(entity={}, alert_fields={}, event_time=None)
    identity = alert_identity(payload)
    assert identity["host"] is None or identity["host"] == ""
    assert identity["account"] is None or identity["account"] == ""
    header = build_report_document(payload, audience="board")["header"]
    assert header["host"] is None
    assert header["detection"] == "Unnamed detection"


# ── the score join ────────────────────────────────────────────────────────────


def test_a_hypothesis_is_joined_to_the_score_the_verdict_gave_it():
    """**Where the first version read the wrong object.**

    `hypotheses[].score` does not exist and never has. Reading it returned
    `None` for every hypothesis on every stored run, so the board document's
    "what was established" section was empty on every alert — and nothing
    failed, because an empty list renders as an empty list.
    """
    scored = scored_hypotheses(_loop())
    assert [(s["id"], s["score"]) for s in scored] == [("H1", "untested"), ("H2", "supported")]
    assert scored[1]["because"] == "no execution was found in process telemetry"
    # Round is carried, because H1 in round 2 is a different hypothesis.
    assert all(s["round"] == 1 for s in scored)


def test_a_score_for_a_hypothesis_nobody_proposed_is_kept_not_dropped():
    """A verdict scoring an id the round never proposed is a defect in the
    loop, and silently dropping it would hide the defect rather than the row."""
    loop = _loop()
    loop["rounds"][0]["stages"][2]["scores"].append(
        {"hypothesis": "H9", "score": "refuted", "because": "invented by the model"}
    )
    ids = [s["id"] for s in scored_hypotheses(loop)]
    assert "H9" in ids


def test_only_tested_hypotheses_reach_the_board_document():
    """A board reader cannot weigh evidence, so they must not be shown a
    model's assertion as a finding. `untested` and `weakened` are reasoning;
    `supported` and `refuted` are the only two the checks decided."""
    doc = build_report_document(_payload(), audience="board")
    established = next(s for s in doc["sections"] if s["id"] == "established")
    body = "\n".join(established["body"])
    assert "An unauthorised probe." in body, "a supported hypothesis was not reported"
    assert "An approved scan." not in body, "an untested hypothesis was reported as established"


# ── the verdict block ─────────────────────────────────────────────────────────


def test_three_verdicts_that_disagree_are_all_named():
    """The run holds up to three and they answer different questions.

    `summary.overall_verdict` is the worst rating any single indicator got,
    the loop's is what its own tests supported, and the narrative's judges the
    alert. On the run this was built from they were malicious, suspicious and
    SUSPICIOUS. A document that prints one word has to say which.
    """
    doc = build_report_document(_payload(), audience="board")
    verdict = doc["verdict"]
    assert verdict["classification"] == "SUSPICIOUS"
    assert "narrative" in verdict["basis"]
    labels = {other["label"]: other["verdict"] for other in verdict["others"]}
    assert labels["Highest-rated single indicator"] == "MALICIOUS"
    assert verdict["disagreement"], "a disagreement between the three was not stated"
    # The sentence is read by a Board, so it has to be a sentence: the first
    # version joined the labels with a semicolon and left the verb singular.
    assert verdict["disagreement"].startswith(
        "These do not agree. The highest-rated single indicator differs from "
        "the figure above"
    ), verdict["disagreement"]
    assert ";" not in verdict["disagreement"]


def test_two_verdicts_disagreeing_are_joined_as_prose_not_as_a_list():
    """Both of the others differing is the two-item case of the same sentence."""
    payload = _payload()
    payload["ai_report"] = {
        **payload["ai_report"],
        "report_markdown": "## 1. Summary\nSomething happened.\n\n## Resolution:\n\n**BENIGN — nothing ran.**\n",
    }
    verdict = build_report_document(payload, audience="board")["verdict"]
    assert verdict["classification"] == "BENIGN"
    assert verdict["disagreement"].startswith(
        "These do not agree. The analysis loop's tested verdict and "
        "the highest-rated single indicator both differ from the figure above"
    ), verdict["disagreement"]


def test_the_indicator_roll_up_is_not_promoted_when_a_narrative_exists():
    """The roll-up leading would escalate a benign alert on one noisy address.
    The control: with no narrative it *is* the answer, and says so."""
    payload = _payload()
    payload["ai_report"] = {}
    payload["analysis_loop"] = {}
    doc = build_report_document(payload, audience="board")
    assert doc["verdict"]["classification"] == "MALICIOUS"
    assert "highest-rated single indicator" in doc["verdict"]["basis"]


# ── absence ───────────────────────────────────────────────────────────────────


def test_a_missing_field_states_that_it_is_missing():
    """Never an empty cell. "The alert carried no account" and "the account
    was blank" are different facts and the table must not merge them."""
    doc = build_report_document(_payload(), audience="board")
    at_risk = next(s for s in doc["sections"] if s["id"] == "at_risk")
    account = next(r for r in at_risk["body"] if r["label"] == "Account involved")
    assert account["value"] is None
    assert account["absent_reason"]


def test_a_run_with_no_analysis_says_so_rather_than_rendering_blank():
    payload = _payload()
    payload["ai_report"] = {}
    doc = build_report_document(payload, audience="board")
    what = next(s for s in doc["sections"] if s["id"] == "what_happened")
    assert what["body"].get("absent") is True
    assert "no written analysis" in what["body"]["reason"]


def test_the_evidence_scope_carries_the_retrieval_cap():
    """The analyst document must say the retrieved count was a floor, for the
    same reason the model's own prompt now does."""
    doc = build_report_document(_payload(), audience="analyst")
    scope = next(s for s in doc["sections"] if s["id"] == "scope")
    retrieved = next(r for r in scope["body"] if "retrieved" in r["label"].lower())
    assert "floor" in (retrieved["value"] or "").lower()


# ── audiences ─────────────────────────────────────────────────────────────────


def test_the_board_document_carries_no_technical_record():
    """Not a shorter analyst report. The sections an analyst needs — refs,
    per-source findings, ATT&CK, the loop's working — are absent by design."""
    board = build_report_document(_payload(), audience="board")
    ids = {s["id"] for s in board["sections"]}
    assert ids == {"what_happened", "at_risk", "established", "open", "decisions"}
    assert not ids & {"indicators", "attack", "hypotheses", "scope", "narrative"}


def test_the_analyst_document_carries_the_whole_record():
    analyst = build_report_document(_payload(), audience="analyst")
    ids = [s["id"] for s in analyst["sections"]]
    for required in ("alert_details", "narrative", "hypotheses", "indicators",
                     "attack", "scope", "methodology"):
        assert required in ids, required


def test_an_unknown_audience_is_refused_rather_than_defaulted():
    """A caller asking for `boardroom` and silently receiving the analyst
    report is a confidentiality bug, not a formatting one."""
    with pytest.raises(ValueError, match="audience must be one of"):
        build_report_document(_payload(), audience="boardroom")


# ── completeness ──────────────────────────────────────────────────────────────


def test_a_report_cut_mid_disposition_is_not_called_complete():
    """**The case a heading count calls complete.**

    On the run this was found on, all nine headings were present and the
    closing `Resolution:` stopped at "an RCE payload reached" with its bold
    marker never closed. Two separate signals, because either alone misses a
    real case.
    """
    cut = (
        "\n\n".join(f"## {name}\nbody" for name in REQUIRED_SECTIONS)
        + "\n\n## Resolution:\n\n**SUSPICIOUS — an RCE payload reached"
    )
    result = report_completeness(cut, depth="detailed")
    assert result["sections_present"] == 9
    assert result["has_disposition"] is True
    assert result["ends_on_a_disposition"] is False
    assert result["complete"] is False


def test_a_report_missing_its_last_five_sections_is_not_called_complete():
    """The other real case: cut inside section 4's table, so sections 5 to 9
    and the disposition never existed. Two of eight recent runs looked like
    this."""
    cut = "\n\n".join(f"## {name}\nbody" for name in REQUIRED_SECTIONS[:4])
    result = report_completeness(cut, depth="detailed")
    assert result["sections_present"] == 4
    assert [m.split(".")[0] for m in result["sections_missing"]] == ["5", "6", "7", "8", "9"]
    assert result["has_disposition"] is False
    assert result["complete"] is False


def test_a_finished_report_is_called_complete():
    """**The positive control, and it caught a false positive.**

    The identifiers table is appended after the disposition with a `---` rule
    between them. Counting that rule as content made every complete report
    read as cut off — a banner on every document is a banner nobody reads.
    """
    whole = (
        "\n\n".join(f"## {name}\nbody" for name in REQUIRED_SECTIONS)
        + "\n\n## Resolution:\n\n**BENIGN — expected maintenance activity.**\n\n---\n\n"
        + "## Resolved Identifiers\n\n| Token | Type | Value |\n| --- | --- | --- |\n"
    )
    result = report_completeness(whole, depth="detailed")
    assert result["complete"] is True
    assert result["ends_on_a_disposition"] is True


def test_the_shorter_formats_have_no_sections_to_be_missing():
    """The brief and concise answers have no headings by design, so reporting
    nine missing sections for them would be a false alarm on every run."""
    for depth in ("brief", "concise"):
        result = report_completeness("Disposition: benign — expected.", depth=depth)
        assert result["applicable"] is False, depth
        assert "sections_missing" not in result


def test_an_incomplete_analysis_raises_a_banner_on_the_document():
    """And a complete one raises none — a warning on every report is noise."""
    payload = _payload()
    payload["ai_report"]["completeness"] = report_completeness(
        "## 1. Summary\nbody", depth="detailed"
    )
    doc = build_report_document(payload, audience="board")
    assert doc["integrity"], "an incomplete analysis produced no warning"
    assert "incomplete" in doc["integrity"]["title"].lower()
    # It must say the gap was left as a gap. A document that quietly filled it
    # would be the worse failure.
    assert "invented" in doc["integrity"]["detail"]
    assert "Re-run the analysis" in doc["integrity"]["detail"]

    payload["ai_report"]["completeness"] = {"applicable": True, "complete": True}
    assert build_report_document(payload, audience="board")["integrity"] is None


# ── the narrative splitter ────────────────────────────────────────────────────


def test_the_narrative_is_split_by_its_own_headings():
    sections = narrative_sections(_payload()["ai_report"]["report_markdown"])
    assert "summary" in sections
    assert sections["summary"].startswith("A POST carrying")
    assert "recommended next steps" in sections
    # The number is stripped so a caller does not depend on it, but the
    # heading text is not rewritten.
    assert "1. summary" not in sections


# ── rendering ─────────────────────────────────────────────────────────────────


def test_a_log_line_that_looks_like_html_reaches_the_page_as_characters():
    """**The narrative is model output written over attacker-controllable log
    text.** A log line containing a script tag is a finding, and it must print
    as a finding rather than execute in whatever renders this.
    """
    from app.services.alert_report_render_service import render_html

    payload = _payload()
    payload["ai_report"]["report_markdown"] = (
        "## 1. Summary\nThe request body contained <script>alert(1)</script> and "
        "**bold text**.\n\n## Resolution:\n\n**SUSPICIOUS — a payload was seen.**\n"
    )
    html = render_html(build_report_document(payload, audience="analyst"))
    assert "<script>" not in html, "a log line's script tag reached the document as a tag"
    assert "&lt;script&gt;" in html
    # And real markdown is still rendered, or the document shows asterisks to
    # a Board.
    assert "<strong>bold text</strong>" in html


def test_both_audiences_render_without_a_template_error():
    """The board document and the analyst document go through different
    branches of the template; a section kind only one of them uses is exactly
    what breaks after a change nobody rendered."""
    from app.services.alert_report_render_service import filename_for, render_html

    for audience in ("board", "analyst"):
        doc = build_report_document(_payload(), audience=audience)
        html = render_html(doc)
        assert doc["header"]["detection"] in html, audience
        assert doc["verdict"]["classification"] in html, audience
        assert filename_for(doc).endswith(".pdf")
    board = filename_for(build_report_document(_payload(), audience="board"))
    analyst = filename_for(build_report_document(_payload(), audience="analyst"))
    assert board != analyst, "the two downloads would overwrite each other"


def test_the_model_is_allowed_to_finish_the_report():
    """**The hard-coded 4096 is why reports were cut off.**

    `analyst_max_output_tokens` already existed and this path never read it.
    Asserted against the real settings object, not a stub: the defect was that
    the configured value was ignored, and a stub would have been ignored just
    as happily.
    """
    from app.config import get_settings
    from app.services.assistant_service import AssistantService

    settings = get_settings()
    service = AssistantService(None, settings=settings)
    assert service._max_output_tokens() == settings.analyst_max_output_tokens
    assert service._max_output_tokens() > 4096, (
        "the output limit is back at or below the value that truncated "
        "4 of the 8 most recent detailed reports"
    )
