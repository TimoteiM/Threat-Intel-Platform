import sys
from pathlib import Path

BACKEND_ROOT = Path(__file__).resolve().parents[3]
sys.path = [path for path in sys.path if path != str(BACKEND_ROOT)]
sys.path.insert(0, str(BACKEND_ROOT))
loaded_app = sys.modules.get("app")
if loaded_app and Path(str(getattr(loaded_app, "__file__", ""))).resolve() == BACKEND_ROOT / "__init__.py":
    sys.modules.pop("app", None)

from app.services import assistant_prompt_service as prompt_service


def test_alert_prompt_uses_sanitized_content_and_required_sections() -> None:
    sanitized_entries = [
        {"entry_label": "alert-1", "sanitized_text": "User [ACCOUNT_1] from 10.0.0.1"},
    ]
    raw_entries = ["User admin from 10.0.0.1"]

    system, user = prompt_service.build_alert_analysis_prompt(
        title="Suspicious login",
        sanitized_entries=sanitized_entries,
        raw_entries=raw_entries,
    )

    # Format replaced 2026-11-02: the mode now writes a SOC ticket body
    # ("SOC Resolution:" / "Resolution:") instead of an Event Interpretation
    # section. Asserting the old heading here would defend the format the
    # rewrite removed.
    assert "soc resolution:" in system.lower()
    assert "event interpretation" not in system.lower()
    assert "executive summary" not in system.lower()
    assert "notable entities" not in system.lower()
    # Moved into the shared DROP_LOW_VALUE_DETAIL block by the 2026-11-02
    # rewrite; the rule is still applied, the wording is the shared one.
    assert "leave out detail that does not change the verdict" in system.lower()
    assert "error codes" in system.lower()
    assert "ip address tokens" in system.lower()
    assert "[ACCOUNT_1]" in user
    assert "10.0.0.1" in user
    assert "admin" not in user


def test_alert_prompt_requires_key_indicator_ips_and_tokens_to_be_preserved() -> None:
    system, _ = prompt_service.build_alert_analysis_prompt(
        title="Proxy connection",
        sanitized_entries=[
            {
                "entry_label": "alert-1",
                "sanitized_text": (
                    "srcip=10.0.0.1 dstip=10.0.0.2 user=[ACCOUNT_1] "
                    'policy="SIEMBIOT_REVERSE_PROXY" dstcountry="Romania"'
                ),
            }
        ],
        raw_entries=["srcip=10.0.0.1 dstip=10.0.0.2 user=vhorga"],
    )

    # The IP-token rule survived the rewrite in shorter wording; what it
    # must still say is that IP tokens are indicators to be reproduced.
    lowered = " ".join(system.lower().split())
    assert "ip address tokens such as [ip_1] are first-class indicators" in lowered
    assert "versions, not ip addresses" in lowered


def test_alert_prompt_requires_endpoint_process_hash_and_attack_observables() -> None:
    system, _ = prompt_service.build_alert_analysis_prompt(
        title="Endpoint alert",
        sanitized_entries=[{"entry_label": "alert-1", "sanitized_text": "processFilePath=C:\\\\Temp\\\\sample.exe"}],
    )

    lowered = " ".join(system.lower().split())
    # The SOC format sets its own shape: one to two paragraphs inside
    # "SOC Resolution:", then a single disposition sentence.
    assert "1-2 concise professional paragraphs" in lowered
    assert "one concise final disposition sentence" in lowered
    assert "120-250 words" in lowered
    # The prompt used to require a hash in every report ("when a file hash is
    # available, include it once...") and to name every concrete process. Both
    # were replaced: a hash is now included only where it is the actionable IOC,
    # and only the one or two processes that drive the verdict are named while
    # the rest are summarised by category. Keeping the old assertions would hold
    # the prompt to rules it deliberately no longer follows.
    assert "only where it is the actionable ioc to block" in lowered
    # Likewise: process-naming discipline is PROCESS_SUMMARIZATION now.
    assert "summarise processes; never enumerate them" in lowered
    assert "do not claim that activity is non-recurring" in lowered


def test_incident_prompt_contains_timeline_iocs_root_cause_sections() -> None:
    system, user = prompt_service.build_incident_correlation_prompt(
        title="Multi-stage incident",
        sanitized_entries=[
            {"entry_label": "event-1", "sanitized_text": "Observed 10.0.0.1"},
            {"entry_label": "event-2", "sanitized_text": "Observed [EMAIL_1]"},
        ],
        raw_entries=["Observed 10.0.0.1", "Observed admin@example.com"],
    )

    assert "timeline" in system.lower()
    assert "attack chain" in system.lower()
    assert "root cause" in system.lower()
    assert "remediation" in system.lower()
    assert "10.0.0.1" in user
    assert "admin@example.com" not in user


def test_prompt_forbids_placeholder_tokens_when_no_tokens_present() -> None:
    _system, user = prompt_service.build_alert_analysis_prompt(
        title="Ransomware alert",
        sanitized_entries=[{"entry_label": "alert-1", "sanitized_text": "classification=Ransomware"}],
        token_map={},
    )

    assert "Tokens present in the evidence above: none" in user
    assert "Do not output placeholder tokens" in user


# --- the SOC ticket format (2026-11-02) -------------------------------------
#
# The alert-analysis mode is what analysts paste alerts into all day, so its
# output goes straight into a ticket. The prompt was rewritten to the SOC
# resolution format the team specified, and the rules below are the parts that
# would be expensive to lose silently.

def test_the_alert_prompt_asks_for_the_soc_ticket_format_and_nothing_else():
    from app.services.assistant_prompt_service import ALERT_ANALYSIS_SYSTEM_PROMPT as P

    assert "SOC Resolution:" in P
    assert "Resolution:" in P
    # The headings the format explicitly bans. `Event Interpretation` was the
    # previous format's only section, so its presence would mean the rewrite
    # was partially reverted.
    for banned in ("Event Interpretation", "Executive Summary", "Impact Assessment",
                   "Root Cause Analysis", "MITRE ATT&CK"):
        assert banned not in P or f"such as Executive" in P, (
            f"{banned!r} is still being requested by the prompt"
        )
    assert "Event Interpretation" not in P


def test_administrative_activity_is_not_suspicious_by_default():
    """The specific failure the team is correcting: a 4732 or a SYSTEM account
    being called suspicious because nothing proved it authorised."""
    from app.services.assistant_prompt_service import ALERT_ANALYSIS_SYSTEM_PROMPT as P

    for event_id in ("4732", "4733", "4728", "4729", "4746", "4756"):
        assert event_id in P, f"Event ID {event_id} is not named as non-malicious"
    assert "authorization could not be verified" in P
    assert "INCONCLUSIVE" in P
    # And the preference for INCONCLUSIVE over SUSPICIOUS when evidence is thin.
    assert "Prefer this over" in P


def test_the_sanitisation_rules_survived_the_rewrite():
    """**The security boundary, not a style rule.**

    The token instructions are what stop the model printing a real hostname
    next to its placeholder. A format rewrite is exactly the kind of change
    that drops them by accident, so they are asserted separately from the
    formatting.
    """
    from app.services.assistant_prompt_service import ALERT_ANALYSIS_SYSTEM_PROMPT as P

    flat = " ".join(P.split())
    assert "Tokens present" in flat
    assert "do not invent tokens" in flat
    assert "no parenthetical, no colon, no inline expansion" in flat
    assert "ignore the raw value and use only the token" in flat


def test_the_length_rules_are_not_appended_twice():
    """`WRITING_STYLE` sets "two to four sentences" and asks for a closing
    disposition. The SOC format sets 120-250 words and has its own
    `Resolution:` heading for the disposition, so appending both would give
    the model two different targets."""
    from app.analyst.analysis_guidance import (
        WRITING_STYLE, WRITING_STYLE_SOC_RESOLUTION,
    )
    from app.services.assistant_prompt_service import ALERT_ANALYSIS_SYSTEM_PROMPT as P

    assert "two to four sentences" in WRITING_STYLE
    assert "two to four sentences" not in WRITING_STYLE_SOC_RESOLUTION
    assert "two to four sentences" not in P
    assert "120-250 words" in P
    # What reaches the page is unchanged — only the length rules are dropped.
    from app.analyst import analysis_guidance as g
    assert g.PROCESS_SUMMARIZATION.strip() in WRITING_STYLE_SOC_RESOLUTION
    assert g.DROP_LOW_VALUE_DETAIL.strip() in WRITING_STYLE_SOC_RESOLUTION


# ── how much report to write ─────────────────────────────────────────────
#
# The ticket body is 120-250 words and forbids headings — deliberately, for a
# ticket. Asked for the depth an analyst gets from the aSIEMmetry agent
# platform, the answer is a second OUTPUT FORMAT over the same discipline
# rules, chosen by the job rather than by a deployment-wide setting.


def test_the_manual_job_gets_the_sectioned_report() -> None:
    system, _ = prompt_service.build_alert_analysis_prompt(
        title="t", sanitized_entries=[], purpose="alert_analysis_manual"
    )
    assert prompt_service.depth_for_purpose("alert_analysis_manual") == "detailed"
    for heading in (
        "## 1. Summary",
        "## 2. Alert details",
        "## 4. Chronology",
        "## 5. Threat intelligence",
        "## 8. What was not established",
    ):
        assert heading in system, heading


def test_the_automatic_job_still_writes_a_ticket_body() -> None:
    """Volume path, and the text that goes straight into a ticket.

    Depth follows the job for the reason the model registry already encodes:
    one `.env` flag would have forced the same answer on both.
    """
    system, _ = prompt_service.build_alert_analysis_prompt(
        title="t", sanitized_entries=[], purpose="alert_analysis_auto"
    )
    assert prompt_service.depth_for_purpose("alert_analysis_auto") == "concise"
    assert "## 4. Chronology" not in system
    assert "Prefer 120-250 words for a normal alert." in system
    # An unknown or absent purpose gets the cheaper, shorter one.
    assert prompt_service.depth_for_purpose(None) == "concise"
    assert prompt_service.depth_for_purpose("something_new") == "concise"


def test_both_depths_carry_the_same_discipline_and_classification_rules() -> None:
    """The preamble is shared, not copied.

    Every rule in it was put there by a specific failure — the Event ID list,
    "lack of context is not Suspicious", the ban on expanding a token in
    parentheses. A second copy would be the stale one inside a month, which
    this codebase has nine examples of.
    """
    concise = prompt_service.ALERT_ANALYSIS_SYSTEM_PROMPT
    detailed = prompt_service.ALERT_ANALYSIS_DETAILED_SYSTEM_PROMPT
    for rule in (
        "EVIDENCE DISCIPLINE",
        "CLASSIFICATION LOGIC",
        "Lack of additional context does NOT by itself mean",
        'Write "[HOST_2]", never "[HOST_2] (host.example)"',
        "4732, 4733, 4728, 4729, 4746 and 4756",
        "INCONCLUSIVE",
    ):
        assert rule in concise, f"{rule} left the concise prompt"
        assert rule in detailed, f"{rule} is missing from the detailed prompt"


def test_the_detailed_report_still_ends_in_a_resolution_line() -> None:
    """Consumers find the disposition by looking for the last `Resolution:`.

    `AssistantService._insert_observables` inserts before it so the ticket's
    final line stays final. A format that dropped the line would have made the
    report longer and less usable at once.
    """
    detailed = prompt_service.ALERT_ANALYSIS_DETAILED_SYSTEM_PROMPT
    assert "## SOC Resolution:" in detailed
    assert detailed.rindex("## Resolution:") > detailed.rindex("## SOC Resolution:")


def test_the_detailed_format_asks_for_nothing_the_platform_cannot_supply() -> None:
    """A heading with no input is an invitation to invent one.

    The model is given four things: the alert body, the analyst's context, the
    VERIFIED RESULTS block and the SIEM LOG CONTEXT block. aSIEMmetry's report
    has sections this platform has no stage behind — hypothesis rounds, an
    evidence ledger, a critic — and asking for those would produce fiction.
    """
    detailed = prompt_service.ALERT_ANALYSIS_DETAILED_SYSTEM_PROMPT
    for absent in ("Hypotheses tested", "evidence ledger", "ROUNDS", "the critic"):
        assert absent not in detailed, f"{absent} has no stage behind it here"


def test_a_next_step_must_be_answered_before_it_is_written() -> None:
    """The user's complaint, in one rule.

    The report listed "ask the endpoint security owner whether this process
    was expected to do this" and "check subsequent registry records" as work
    for the analyst. The first is answerable from the model's own knowledge of
    how an EDR behaves; the second was answerable from a detection history the
    platform already held. A step is only a step if nothing in the report and
    nothing the model knows settles it.
    """
    detailed = prompt_service.ALERT_ANALYSIS_DETAILED_SYSTEM_PROMPT
    assert "only things this report has not already settled" in detailed
    assert "Before you write a step, answer it" in detailed
    # The specific class of question that was being handed back.
    assert "is this process expected to do this" in detailed
    assert "handing it back unanswered is the report failing to do its job" in detailed
    # And the closing of the other half: re-reading this report is not a step.
    assert "re-read evidence that is already in this report is not a step" in detailed


def test_a_genuine_question_for_a_person_still_has_a_place() -> None:
    """The rule above must not delete the section.

    Some answers really do live with a person — whether a change was intended,
    whether a user ran something. Those belong here, with the role named and
    the meaning of each answer stated, or the analyst is left to guess what
    they would do with a yes.
    """
    detailed = prompt_service.ALERT_ANALYSIS_DETAILED_SYSTEM_PROMPT
    assert "## 9. Recommended next steps" in detailed
    assert "truly depends" in detailed
    assert "name" in detailed and "the exact question to ask them" in detailed
    assert "what each possible answer would mean" in detailed


def test_the_platform_still_declares_it_changed_nothing() -> None:
    """Pre-existing and load-bearing: this platform executes nothing.

    Re-asserted because section 9 was rewritten around it and the sentence sat
    in the middle of the replaced text.
    """
    detailed = prompt_service.ALERT_ANALYSIS_DETAILED_SYSTEM_PROMPT
    assert "this platform executed nothing and changed nothing" in detailed


def test_paths_must_be_copied_character_for_character() -> None:
    """GPT-6-sol wrote `HKLMSOFTWAREWOW6432NodeMicrosoftAMSIProviders\\{GUID}`.

    Measured on the live re-run of the AMSI alert: the alert body carried
    `TargetObject: HKLM\\SOFTWARE\\...\\Providers\\{GUID}` with all six
    separators, our boundary round-trip is the identity on that exact string
    (proved in `test_alert_body_outbound_boundary`), and the pre-restore copy
    of the report is mangled identically to the restored one — so the model
    dropped them, not us. A registry key without its separators cannot be
    pasted into a console or searched for; it names nothing.

    Section 2 is where this bites, because the detailed format is the first
    one to ask for a table of verbatim alert values. The concise format never
    quoted a path, which is why this surfaced only now.
    """
    detailed = prompt_service.ALERT_ANALYSIS_DETAILED_SYSTEM_PROMPT
    assert "character for character" in detailed
    assert "six backslashes" in detailed
    # The rule has to SHOW the shape, not just describe it, and the example
    # must itself be intact — a mangled example teaches the mangling.
    assert r"HKLM\SOFTWARE\WOW6432Node\Microsoft\AMSI\Providers" in detailed
    assert r"C:\Program Files\Vendor\service.exe" in detailed
    assert "HKLMSOFTWAREWOW6432Node" in detailed, "the counter-example is missing"
    # The specific model behaviour being corrected. Matched on a fragment that
    # does not straddle the prompt's line wrap — the full sentence breaks after
    # "escape", and an assertion written across that break fails on a prompt
    # that is perfectly correct.
    assert "Do not treat a backslash as an escape" in detailed
    assert "never write it with the separators missing" in detailed


def test_the_verbatim_rule_stays_out_of_the_concise_prompt() -> None:
    """The ticket body quotes no paths, so it pays nothing for this."""
    assert "character for character" not in prompt_service.ALERT_ANALYSIS_SYSTEM_PROMPT


def test_the_assistant_answers_briefly_and_the_alert_page_does_not():
    """The two jobs differ in their input, so they differ in their answer.

    Asked for on 2026-12-28: the assistant is where an analyst pastes logs and
    wants a summary of what happened, not the alert body page's sectioned
    report. The pairing is the assertion — a change that shortened both, or
    that shortened neither, would be wrong in the same way.
    """
    assert prompt_service.depth_for_purpose("assistant_alert_analysis") == "brief"
    assert prompt_service.depth_for_purpose("alert_analysis_manual") == "detailed"

    brief, _ = prompt_service.build_alert_analysis_prompt(
        title="t", sanitized_entries=[], purpose="assistant_alert_analysis"
    )
    # Not the sectioned report, and not the ticket body either.
    for heading in ("## 1. Summary", "## 4. Chronology", "## 9. Recommended next steps"):
        assert heading not in brief, heading
    assert "SOC Resolution:" not in brief
    assert "Prefer 120-250 words" not in brief
    assert "Disposition: <benign|suspicious|malicious|inconclusive>" in brief


def test_the_brief_answer_says_what_it_did_not_look_at():
    """A disposition from pasted logs alone must carry its own scope.

    This is the one surface with no SIEM window, no indicator enrichment, no
    sandbox and no detection history behind it, and it still returns a verdict
    word. Without the scope paragraph that word reads as the platform's
    considered answer — the misreading the format itself would be causing, and
    the reason `inconclusive` is named as a correct outcome rather than a
    failure to reach one.
    """
    # Whitespace-normalised: where the prompt happens to wrap is not the
    # contract, and asserting on the wrap makes reflowing a paragraph a test
    # failure. The first version of this test failed on exactly that.
    brief = " ".join(prompt_service.ALERT_ANALYSIS_BRIEF_SYSTEM_PROMPT.split())
    for rule in (
        "No SIEM window around them has been retrieved",
        "no indicator has been checked against any threat intelligence source",
        "the detection's history on this estate has not been consulted",
        "is a correct disposition, not a failure to reach one",
        "Never write that a thing is clean because nothing here shows it dirty",
    ):
        assert rule in brief, rule


def test_all_three_depths_carry_the_same_discipline_rules():
    """A shorter answer is not a looser one.

    The preamble is shared rather than copied for the reason the file says:
    every rule in it was put there by a specific failure. The brief format
    arriving without them would be the tenth instance of
    [[second-implementation-is-the-stale-one]] in this codebase.
    """
    prompts = {
        "concise": prompt_service.ALERT_ANALYSIS_SYSTEM_PROMPT,
        "detailed": prompt_service.ALERT_ANALYSIS_DETAILED_SYSTEM_PROMPT,
        "brief": prompt_service.ALERT_ANALYSIS_BRIEF_SYSTEM_PROMPT,
    }
    for rule in (
        "EVIDENCE DISCIPLINE",
        "CLASSIFICATION LOGIC",
        "Lack of additional context does NOT by itself mean",
        'Write "[HOST_2]", never "[HOST_2] (host.example)"',
        "4732, 4733, 4728, 4729, 4746 and 4756",
        "INCONCLUSIVE",
    ):
        for depth, prompt in prompts.items():
            assert rule in prompt, f"{rule} is missing from the {depth} prompt"


def test_every_purpose_the_registry_offers_has_a_decided_depth():
    """The general form, so the next job added cannot inherit `concise` by
    omission without someone saying that is what they meant.

    `alert_analysis_auto` is the one deliberate `concise` in the mapping: it is
    the high-volume ingested path and the ticket body is the point. Anything
    else arriving here unnamed is a new purpose nobody classified.
    """
    from app.services import ai_model_registry as registry

    decided_elsewhere = {
        "incident_correlation",
        "case_story",
        "attack_mapping",
        "email_interpretation",
        "screenshot_form_detection",
        "indicator_investigation",
    }
    unclassified = [
        p.key
        for p in registry.PURPOSES
        if p.key not in prompt_service.PURPOSE_DEPTH and p.key not in decided_elsewhere
    ]
    assert unclassified == [], (
        "new purposes with no decided report depth, defaulting to concise: "
        f"{unclassified}"
    )

    # Every depth the mapping names must resolve to a prompt that exists.
    for purpose, depth in prompt_service.PURPOSE_DEPTH.items():
        system, _ = prompt_service.build_alert_analysis_prompt(
            title="t", sanitized_entries=[], purpose=purpose
        )
        assert system, purpose
        assert depth in ("brief", "concise", "detailed"), (purpose, depth)
