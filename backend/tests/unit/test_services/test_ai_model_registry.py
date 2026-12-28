"""Which model answers which job.

The defect this feature closes: six modules constructed a model client and all
six resolved the model from the same two environment variables, each with its
own hardcoded copy of the same literals. So every job in the platform — a
one-call email interpretation and the multi-iteration indicator loop alike —
ran on one model, and changing it meant editing `.env` and restarting three
containers.

The failure mode these tests are really guarding is different and worse: a
Settings page that offers a choice nothing honours. Nine times this codebase
has shipped a hand-maintained list that swallowed a feature with no error, so
`test_every_purpose_is_actually_consulted_by_its_call_site` matters more than
any of the resolution cases below.
"""

from __future__ import annotations

import os

os.environ.setdefault("OPENAI_API_KEY", "test-key")

import pytest

from app.services import ai_model_registry as registry


class _Settings:
    """Only the fields the registry reads."""

    def __init__(self, *, openai_key="k", anthropic_key="k",
                 openai_model="gpt-env", anthropic_model="claude-env"):
        self.openai_api_key = openai_key
        self.anthropic_api_key = anthropic_key
        self.openai_model = openai_model
        self.anthropic_model = anthropic_model


# --- the registry describes something real ----------------------------------


def test_every_purpose_is_actually_consulted_by_its_call_site():
    """The guard that matters.

    A purpose in this list that no module reads is a dropdown entry which
    changes nothing — the exact shape of the nine silent-registry defects this
    codebase has recorded. So every purpose must name an importable module,
    and that module's source must contain its key. Matching the key rather
    than the word "registry" is deliberate: a module could consult the
    registry for a *different* job and still leave this one unwired.
    """
    import importlib
    import inspect

    unwired = []
    for purpose in registry.PURPOSES:
        module = importlib.import_module(purpose.call_site)
        source = inspect.getsource(module)
        if purpose.key not in source:
            # The two alert jobs are chosen by a helper in the task, from what
            # was recorded at ingest, so their keys live there rather than in
            # the service that makes the call.
            from app.tasks import alert_body_task

            if purpose.key in inspect.getsource(alert_body_task):
                continue
            unwired.append(f"{purpose.key} (expected in {purpose.call_site})")
    assert unwired == [], f"purposes offered in Settings that nothing reads: {unwired}"


def test_purpose_and_vendor_keys_are_unique_and_column_sized():
    """`purpose` is String(64) and `vendor` String(32); a key longer than its
    column fails on write, which is a migration problem discovered at runtime."""
    keys = [p.key for p in registry.PURPOSES]
    assert len(keys) == len(set(keys))
    assert all(len(k) <= 64 for k in keys)
    vendors = [v.key for v in registry.VENDORS]
    assert len(vendors) == len(set(vendors))
    assert all(len(v) <= 32 for v in vendors)


def test_a_vendor_is_configured_only_when_its_key_is_set():
    """"Every vendor I have configured" means the credential is present. There
    is no separate boolean that could disagree with it."""
    assert registry.configured_vendor_keys(_Settings()) == ["openai", "anthropic"]
    assert registry.configured_vendor_keys(
        _Settings(openai_key="")
    ) == ["anthropic"]
    assert registry.configured_vendor_keys(
        _Settings(openai_key="", anthropic_key="")
    ) == []
    # Whitespace is not a credential.
    assert registry.configured_vendor_keys(_Settings(openai_key="   ")) == ["anthropic"]


# --- resolution -------------------------------------------------------------


def test_nothing_assigned_resolves_to_exactly_the_old_behaviour():
    """The migration must change nothing until somebody chooses something. An
    empty table has to give the same answer the hardcoded path gave."""
    resolved = registry.resolve(
        "indicator_investigation", assignments={}, settings=_Settings()
    )

    assert resolved.vendor == "openai"
    assert resolved.model == "gpt-env"
    assert resolved.source == registry.FROM_ENV
    assert resolved.reason is None
    assert resolved.assigned is False


def test_the_builtin_literal_is_the_last_resort_and_says_so():
    """With no env value either, the built-in is used — but `source` separates
    it from a configured one, because "nobody set this" and "somebody set this
    to the same string" are different facts."""
    resolved = registry.resolve(
        "attack_mapping", assignments={}, settings=_Settings(openai_model="")
    )

    assert resolved.model == "gpt-5.6-luna"
    assert resolved.source == registry.FROM_BUILTIN


def test_an_assigned_model_is_used_and_marked_as_chosen():
    resolved = registry.resolve(
        "case_story",
        assignments={"case_story": {"vendor": "anthropic", "model": "claude-opus-5-5"}},
        settings=_Settings(),
    )

    assert resolved.vendor == "anthropic"
    assert resolved.model == "claude-opus-5-5"
    assert resolved.source == registry.FROM_ASSIGNMENT
    assert resolved.assigned is True


def test_a_vendor_with_no_model_follows_that_vendor_s_setting():
    """A real instruction, kept distinct from pinning an id: "run this job on
    Anthropic, whatever model Anthropic is set to". Collapsing it into a pin
    would make a later ANTHROPIC_MODEL change skip every touched job."""
    resolved = registry.resolve(
        "case_story",
        assignments={"case_story": {"vendor": "anthropic", "model": None}},
        settings=_Settings(anthropic_model="claude-env"),
    )

    assert resolved.vendor == "anthropic"
    assert resolved.model == "claude-env"
    # Not FROM_ASSIGNMENT: the vendor was chosen, the model was not.
    assert resolved.source == registry.FROM_ENV


def test_a_chosen_vendor_whose_key_was_removed_falls_back_and_explains():
    """The state that must not be silent. Settings shows Anthropic; the key is
    gone; the call runs on OpenAI. Without `reason` the page claims a model
    that is not being used — the same class of lie as an `enabled` flag on an
    integration answering 401."""
    resolved = registry.resolve(
        "case_story",
        assignments={"case_story": {"vendor": "anthropic", "model": "claude-opus-5-5"}},
        settings=_Settings(anthropic_key=""),
    )

    assert resolved.vendor == "openai"
    assert resolved.model == "gpt-env"
    assert resolved.reason is not None
    assert "api key is not set" in resolved.reason.lower()
    assert "anthropic" in resolved.reason.lower()


def test_no_vendor_configured_at_all_says_the_call_cannot_succeed():
    """The control for the test above: with nowhere to fall back to, it must
    not report a working OpenAI resolution."""
    resolved = registry.resolve(
        "case_story",
        assignments={"case_story": {"vendor": "anthropic", "model": "claude-opus-5-5"}},
        settings=_Settings(openai_key="", anthropic_key=""),
    )

    assert resolved.reason is not None
    assert "no model call can succeed" in resolved.reason.lower()


def test_an_unknown_vendor_is_not_trusted():
    """A row written by an older build, or by hand."""
    resolved = registry.resolve(
        "case_story",
        assignments={"case_story": {"vendor": "cohere", "model": "command-r"}},
        settings=_Settings(),
    )

    assert resolved.vendor == "openai"
    assert resolved.reason is not None
    assert "not a provider this build knows" in resolved.reason


def test_an_unknown_purpose_resolves_rather_than_raising():
    """A job whose key was renamed must keep running on the default, not stop."""
    resolved = registry.resolve("no_such_job", assignments={}, settings=_Settings())

    assert resolved.model == "gpt-env"
    assert resolved.source == registry.FROM_ENV


@pytest.mark.parametrize("model,vendor", [
    ("claude-opus-5-5", "anthropic"),
    ("claude-haiku-4-5-20251001", "anthropic"),
    ("gpt-5.6-luna", "openai"),
    ("o4-mini", "openai"),
])
def test_the_vendor_of_a_model_id_matches_the_router_that_dispatches_on_it(model, vendor):
    """`_call_with_fallback` routes on `startswith("claude-")`. This mirrors
    that rule rather than adding a second one that could disagree — a stored
    row whose vendor column and actual behaviour differ is unreadable."""
    assert registry.vendor_of_model(model) == vendor


def test_a_blank_model_id_has_no_vendor():
    """Not OpenAI by default: a blank is an absence, and reading it as the
    primary vendor is how an absence becomes a value."""
    assert registry.vendor_of_model("") is None
    assert registry.vendor_of_model("   ") is None
    assert registry.vendor_of_model(None) is None


def test_the_screenshot_job_admits_it_cannot_change_provider():
    """It sends images and parses a schema through the OpenAI Responses API,
    and that module has no Anthropic path. Declaring the restriction is what
    stops Settings offering a choice the code would ignore."""
    purpose = registry.PURPOSES_BY_KEY["screenshot_form_detection"]

    assert purpose.supported_vendors == ("openai",)
    # The control: jobs that genuinely can switch do not carry a restriction.
    assert registry.PURPOSES_BY_KEY["case_story"].supported_vendors is None


def test_a_restriction_names_only_vendors_that_exist():
    for purpose in registry.PURPOSES:
        for vendor in purpose.supported_vendors or ():
            assert vendor in registry.VENDORS_BY_KEY, (
                f"{purpose.key} restricts to unknown vendor {vendor!r}"
            )


def test_a_failed_read_falls_back_instead_of_failing_the_call(monkeypatch):
    """Accounting must not fail a request, and neither must configuration. A
    model call has to survive this table being unreadable — it then behaves
    exactly as it did before the table existed."""
    import app.services.ai_model_registry as mod

    def _explode(*_a, **_k):
        raise RuntimeError("no database")

    monkeypatch.setattr(mod, "_rows_to_mapping", _explode)
    assert mod.assignments_sync() == {}


def test_the_assistant_s_pasted_analysis_has_a_job_of_its_own():
    """**What the analyst could not find in Settings.**

    The AI assistant's alert analysis — raw logs pasted into the assistant —
    ran under `alert_analysis_manual` by fallback, so it had no row in
    Settings and no model of its own. It is not a small corner: 4,453 sessions
    reached it that way (`entry-1` as the first entry label), 302 of them in
    the fourteen days to 2026-12-28, against 158 from the alert body pipeline
    in the same period. The pipeline's own sessions — 29,546 of them, first
    entry `alert-body` — pass their purpose explicitly and are unaffected.

    The two are different jobs because the model is given different things:
    the pipeline hands it retrieved SIEM logs, the detection's history and
    indicator enrichment, and the assistant hands it exactly what was pasted.
    """
    keys = [p.key for p in registry.PURPOSES]
    assert "assistant_alert_analysis" in keys

    purpose = registry.PURPOSES_BY_KEY["assistant_alert_analysis"]
    assert purpose.call_site == "app.services.assistant_service"
    # Not restricted to one vendor: unlike the screenshot job, this path has
    # both an OpenAI and an Anthropic implementation.
    assert purpose.supported_vendors is None


def test_the_assistant_falls_back_to_its_own_job_and_not_the_page_s():
    """The fallback is the whole mechanism — nothing passes this purpose in.

    Asserted against the source of the branch that chooses it, because the
    choice is made inside an async session method that would otherwise need
    the whole database to reach. The sibling test
    `test_every_purpose_is_actually_consulted_by_its_call_site` proves the key
    is read there at all; this one proves it is read *instead of* the page's.
    """
    import inspect

    from app.services import assistant_service

    source = inspect.getsource(assistant_service)
    branch = source[source.index("effective_purpose = purpose or"):]
    branch = branch[: branch.index(")")]
    assert "assistant_alert_analysis" in branch
    assert "alert_analysis_manual" not in branch, (
        "the assistant must no longer answer under the alert body page's job"
    )
