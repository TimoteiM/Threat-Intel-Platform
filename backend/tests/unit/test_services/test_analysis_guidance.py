"""
The shared reasoning rules must actually reach the prompts that need them.

These rules exist because the same misreadings kept arriving from different
prompts. They live in one module and are composed in, so the risk is no longer
divergence between copies — it is a composition quietly being dropped in a
refactor, which nothing else would catch.
"""

from __future__ import annotations

import re

from app.analyst import analysis_guidance as g
from app.analyst.system_prompt import ANALYST_SYSTEM_PROMPT
from app.services.assistant_prompt_service import (
    ALERT_ANALYSIS_SYSTEM_PROMPT,
    INCIDENT_CORRELATION_SYSTEM_PROMPT,
)
from app.services.attack_ai_service import SYSTEM_PROMPT as ATTACK_SYSTEM_PROMPT


def _flat(text: str) -> str:
    return re.sub(r"\s+", " ", text).strip().lower()


def _contains(prompt: str, block: str) -> bool:
    return _flat(block) in _flat(prompt)


# ── The blocks themselves ────────────────────────────────────────────────────

def test_ip_roles_cover_every_class_and_reject_federated_travel():
    block = _flat(g.IP_ROLE_CLASSIFICATION)
    for role in ("end-user client", "service / api backend", "cloud / cdn egress",
                 "nat / vpn / proxy egress", "external actor"):
        assert role in block, f"IP role missing: {role}"
    # The specific misreading this exists to stop.
    assert "not evidence of anomalous location or travel" in block
    assert "two or more interactive human logins" in block


def test_vendor_scores_are_inputs_not_conclusions():
    block = _flat(g.VENDOR_RISK_SCORES)
    assert "inputs to weigh, not conclusions to adopt" in block
    # The self-justifying sentence that prompted the rule.
    assert "the verified verdict is malicious" in block
    assert "in the same breath" in block


def test_benign_patterns_name_each_named_case():
    block = _flat(g.KNOWN_BENIGN_PATTERNS)
    for case in ("gpscript.exe", "silverfort", "windowsupdate.com",
                 "seloaddriverprivilege", "heur"):
        assert case in block, f"benign pattern missing: {case}"
    # Naming a pattern must not become a way to skip the alert.
    assert "not a reason to skip the alert" in block


def test_attempted_is_distinguished_from_successful():
    block = _flat(g.ATTEMPTED_VS_SUCCESSFUL)
    assert "is an attempt, not a successful connection" in block
    assert "a finding, not a reason to escalate" in block


def test_decode_promises_must_be_kept():
    assert "dangling promise" in _flat(g.FINISH_EVERY_DECODE)


def test_verdict_must_match_its_reasoning():
    block = _flat(g.VERDICT_COHERENCE)
    assert "choose one verdict" in block
    assert "no malicious payload or confirmed compromise" in block


# ── Composition into each prompt ─────────────────────────────────────────────

def test_alert_and_correlation_prompts_carry_every_rule():
    """Both interpret a whole alert, so both need all six."""
    for prompt in (ALERT_ANALYSIS_SYSTEM_PROMPT, INCIDENT_CORRELATION_SYSTEM_PROMPT):
        for block in (g.IP_ROLE_CLASSIFICATION, g.VENDOR_RISK_SCORES,
                      g.KNOWN_BENIGN_PATTERNS, g.ATTEMPTED_VS_SUCCESSFUL,
                      g.FINISH_EVERY_DECODE, g.VERDICT_COHERENCE):
            assert _contains(prompt, block)


def test_indicator_analyst_carries_the_rules_it_can_act_on():
    for block in (g.IP_ROLE_CLASSIFICATION, g.VENDOR_RISK_SCORES,
                  g.KNOWN_BENIGN_PATTERNS, g.ATTEMPTED_VS_SUCCESSFUL,
                  g.FINISH_EVERY_DECODE, g.VERDICT_COHERENCE):
        assert _contains(ANALYST_SYSTEM_PROMPT, block)


def test_attack_mapper_gets_the_rules_that_change_a_mapping():
    """
    IP roles are in here deliberately: a service backend or CDN egress address
    is not command-and-control, and mapping an exfiltration technique onto
    federated-auth traffic invents an attack out of ordinary topology.
    """
    for block in (g.IP_ROLE_CLASSIFICATION, g.KNOWN_BENIGN_PATTERNS,
                  g.ATTEMPTED_VS_SUCCESSFUL):
        assert _contains(ATTACK_SYSTEM_PROMPT, block)

    # It proposes techniques rather than a verdict, so verdict coherence would
    # be dead weight on every call.
    assert not _contains(ATTACK_SYSTEM_PROMPT, g.VERDICT_COHERENCE)


def test_attack_mapper_still_returns_only_json():
    """The guidance is appended to a prompt whose output contract is strict."""
    assert "return only json" in _flat(ATTACK_SYSTEM_PROMPT)


# ── Writing style ────────────────────────────────────────────────────────────

def test_writing_style_reaches_the_alert_prompt():
    """Everything about WHAT reaches the page still applies to alert analysis.

    `LENGTH_TONE_AND_CLOSING` is deliberately excluded as of 2026-11-02, for
    the same reason the correlation variant below excludes it: the alert mode
    now writes a fixed SOC ticket body whose own prompt sets the length
    (120-250 words) and supplies the closing disposition as a named
    `Resolution:` section. Keeping it would set a second, shorter target —
    "a clear case is often two to four sentences" — and duplicate a section
    the format already has a heading for.
    """
    for block in (g.PROCESS_SUMMARIZATION, g.INTERNAL_IP_COLLAPSE,
                  g.PUBLIC_IP_IDENTITY_CARD, g.OUTCOME_OVER_REPUTATION,
                  g.DROP_LOW_VALUE_DETAIL):
        assert _contains(ALERT_ANALYSIS_SYSTEM_PROMPT, block)
    assert not _contains(ALERT_ANALYSIS_SYSTEM_PROMPT, g.LENGTH_TONE_AND_CLOSING)
    # The format supplies its own length and its own closing section instead.
    flat = _flat(ALERT_ANALYSIS_SYSTEM_PROMPT)
    assert "120-250 words" in flat
    assert "one concise final disposition sentence" in flat


def test_correlation_gets_the_style_but_not_the_resolution_length_rules():
    """
    Correlation writes a multi-section incident report with its own Timeline and
    Indicators of Compromise. The two-to-four-sentence resolution shape, ending
    on a single disposition line, would fight that structure.
    """
    for block in (g.PROCESS_SUMMARIZATION, g.INTERNAL_IP_COLLAPSE,
                  g.PUBLIC_IP_IDENTITY_CARD, g.OUTCOME_OVER_REPUTATION,
                  g.DROP_LOW_VALUE_DETAIL):
        assert _contains(INCIDENT_CORRELATION_SYSTEM_PROMPT, block)
    assert not _contains(INCIDENT_CORRELATION_SYSTEM_PROMPT, g.LENGTH_TONE_AND_CLOSING)


def test_alert_prompt_no_longer_orders_a_hash_into_every_report():
    """
    It used to say "when a file hash is available, include it once in a short
    final sentence with its algorithm", which directly contradicts dropping
    low-value forensic detail. Two contradictory orders in one prompt produce
    inconsistent reports, so the old rule was rewritten rather than buried.
    """
    flat = _flat(ALERT_ANALYSIS_SYSTEM_PROMPT)
    assert "include it once in a short final sentence" not in flat
    assert "only where it is the actionable ioc to block" in flat


def test_alert_prompt_keeps_naming_the_process_that_drives_the_verdict():
    """Summarising the cluster must not licence vagueness about what mattered."""
    flat = _flat(ALERT_ANALYSIS_SYSTEM_PROMPT)
    assert "name explicitly the one or two processes that actually drive the verdict" in flat
    # ...while everything else is reduced to a category.
    assert "reduce everything else to its category" in flat


def test_public_ip_never_appears_without_identity_or_role():
    """
    The card is required where identity is the finding; a well-known role may
    stand in for it. What is never allowed is a bare address with neither —
    that was the gap the first version of this rule left open.
    """
    block = _flat(g.PUBLIC_IP_IDENTITY_CARD)
    assert "never refer to a public ip by number alone" in block
    assert "carries either its identity card or a named role" in block
    # When to print the card in full.
    assert "vouching for an address" in block
    assert "isp or usage type is the evidence" in block
    # When a role may stand in, and the limit on inferring one.
    assert "name the role in prose instead of printing the card" in block
    assert "do not infer a role the enrichment does not support" in block


# ── a product maintaining its own registration ───────────────────────────────

def test_an_edr_maintaining_its_own_amsi_registration_is_a_known_shape():
    """The question the report handed back instead of answering.

    A CrowdStrike sensor deleting its own AMSI provider key is a routine
    consequence of an uninstall, an upgrade or a prevention-policy change, and
    a model that knows this can say so from the alert alone — no log context,
    no analyst, no callback. This platform had investigated the same detection
    108 times before asking a human whether it was expected.
    """
    block = _flat(g.KNOWN_BENIGN_PATTERNS)
    assert "endpoint security product maintaining its own registration" in block
    assert "csfalconservice.exe" in block
    assert "amsi" in block and "providers" in block
    assert "wow6432node" in block
    # Named by behaviour, not only by one vendor's binary, or the rule covers
    # exactly one product.
    for vendor_binary in ("msmpeng.exe", "mssense.exe", "sentinelagent.exe"):
        assert vendor_binary in block


def test_the_benign_shape_is_stated_with_its_inversion_attached():
    """**The dangerous direction.**

    Deleting a key under `AMSI\\Providers` is T1562.001, and the benign case
    and the attack produce the same registry record. A guidance bullet that
    taught only the benign half would turn this platform into one that closes
    the real thing — so the inversion is not a separate rule that could be
    dropped independently, it is part of the same bullet.
    """
    block = _flat(g.KNOWN_BENIGN_PATTERNS)
    assert "t1562.001" in block
    assert "the inversion is the real finding" in block
    # What actually separates them, named — otherwise the warning is unactionable.
    assert "unsigned binary" in block
    assert "user-writable path" in block
    assert "one vendor's binary removing another vendor's provider" in block
    assert "never settle it on the key alone" in block


def test_naming_a_benign_shape_never_licenses_skipping_the_alert():
    """Pre-existing rule, re-asserted because a new bullet sits under it.

    The bullet above is the strongest "this is probably fine" statement in the
    file, which makes it the one most likely to be read as permission to stop.
    """
    block = _flat(g.KNOWN_BENIGN_PATTERNS)
    assert "naming one of these is not a reason to skip the alert" in block
    assert "state what triggered it" in block
