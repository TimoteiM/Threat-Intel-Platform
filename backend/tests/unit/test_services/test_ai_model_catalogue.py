"""The list of models Settings offers, asked of the provider.

Typing a model id by hand is how a typo reaches production, so the panel offers
a list — fetched from each vendor's own API, because a catalogue written down
here is wrong within weeks.

The filter is the part worth testing. `GET /v1/models` carries no capability
field, so removing the families that cannot answer a text prompt is a
name-based heuristic. These tests pin it against the families the live account
actually returned on 2026-12-18 — 94 ids, 45 of them non-text — so a future
change to the markers has to be deliberate.
"""

from __future__ import annotations

import os

os.environ.setdefault("OPENAI_API_KEY", "test-key")

import pytest

from app.services import ai_model_catalogue as cat


class _Settings:
    def __init__(self, *, openai_key="k", anthropic_key="k"):
        self.openai_api_key = openai_key
        self.anthropic_api_key = anthropic_key
        self.openai_model = "gpt-env"
        self.anthropic_model = "claude-env"


@pytest.fixture(autouse=True)
def _clear_cache():
    cat._CACHE.clear()
    yield
    cat._CACHE.clear()


# --- the filter -------------------------------------------------------------


@pytest.mark.parametrize("model_id", [
    "gpt-5.6-luna", "gpt-4.1", "gpt-4o-mini", "chat-latest", "o4-mini",
    "claude-opus-5-5", "gpt-5-search-api",
])
def test_text_models_are_kept(model_id):
    assert cat.is_text_model(model_id) is True


@pytest.mark.parametrize("model_id", [
    # Every one of these was in the live listing and would have been offered.
    "gpt-image-1", "gpt-realtime", "gpt-audio-mini", "gpt-live-transcribe",
    "tts-1", "text-embedding-3-small", "text-embedding-ada-002",
    "omni-moderation-latest", "whisper-1", "gpt-realtime-whisper",
    "dall-e-3", "sora-2",
])
def test_models_that_cannot_answer_a_prompt_are_excluded(model_id):
    """Offering these would fill the dropdown with models that fail on first
    use — the same shape as a registry entry nothing reads, except the user
    finds out by breaking a job."""
    assert cat.is_text_model(model_id) is False


def test_a_blank_id_is_not_a_model():
    """Absence is not a value: a blank must not pass as text-capable and end up
    in the list as an empty option."""
    assert cat.is_text_model("") is False
    assert cat.is_text_model(None) is False


# --- fetching ---------------------------------------------------------------


def test_an_unset_key_names_the_variable_to_set():
    """Not "no models": a reader needs to know this is configuration, not an
    outage, and which variable it is."""
    models, reason = cat.for_vendor("anthropic", _Settings(anthropic_key=""))

    assert models == []
    assert reason is not None
    assert "ANTHROPIC_API_KEY" in reason


def test_a_rejected_key_says_every_call_is_failing(monkeypatch):
    """Measured on this deployment: ANTHROPIC_API_KEY is well-formed
    (`sk-ant-`, 108 chars) and rejected with 401 on both `models.list` and
    `messages.create`. That is not a listing problem — it means the Anthropic
    fallback is dead platform-wide, and the panel is where somebody will see
    it, so the wording has to say so rather than "could not fetch"."""
    def _reject(_settings):
        raise RuntimeError("Error code: 401 - authentication_error: invalid x-api-key")

    monkeypatch.setitem(cat._FETCHERS, "anthropic", _reject)
    models, reason = cat.for_vendor("anthropic", _Settings())

    assert models == []
    assert "rejected the configured API key" in reason
    assert "every call this platform makes" in reason


def test_an_ordinary_failure_does_not_claim_the_key_is_bad(monkeypatch):
    """The control for the test above. A timeout is not an auth problem, and
    reporting it as one sends somebody to rotate a working credential."""
    def _timeout(_settings):
        raise TimeoutError("timed out")

    monkeypatch.setitem(cat._FETCHERS, "openai", _timeout)
    models, reason = cat.for_vendor("openai", _Settings())

    assert models == []
    assert "rejected" not in reason
    assert "still type a model id" in reason


def test_a_failure_returns_a_list_rather_than_raising(monkeypatch):
    """A provider outage must not make a model unchangeable, and must not take
    the Settings page down with it."""
    def _explode(_settings):
        raise RuntimeError("boom")

    monkeypatch.setitem(cat._FETCHERS, "openai", _explode)
    models, reason = cat.for_vendor("openai", _Settings())

    assert models == []
    assert reason is not None


def test_the_list_is_cached_and_refresh_bypasses_it(monkeypatch):
    """Two provider round-trips on every Settings render is a slow page for a
    list that is the same all week — but a model released since the last fetch
    would otherwise be unselectable until the cache expired."""
    calls = []

    def _count(_settings):
        calls.append(1)
        return [{"id": "gpt-x", "label": "gpt-x"}], None

    monkeypatch.setitem(cat._FETCHERS, "openai", _count)

    cat.for_vendor("openai", _Settings())
    cat.for_vendor("openai", _Settings())
    assert len(calls) == 1, "the second read should have been served from cache"

    cat.for_vendor("openai", _Settings(), refresh=True)
    assert len(calls) == 2


def test_an_unknown_vendor_is_refused():
    models, reason = cat.for_vendor("cohere", _Settings())

    assert models == []
    assert "not a provider this build can call" in reason


# --- keeping the model in use ----------------------------------------------


def test_a_model_in_use_but_unlisted_is_still_offered():
    """A deprecated or account-scoped id must still appear, or the dropdown
    silently drops the value the platform is actually using and the first save
    changes the model by accident."""
    listed = [{"id": "gpt-4.1", "label": "gpt-4.1"}]

    result = cat.with_current(listed, "gpt-5.6-luna")

    assert [m["id"] for m in result] == ["gpt-5.6-luna", "gpt-4.1"]
    assert "not listed" in result[0]["label"]


def test_a_model_already_listed_is_not_duplicated():
    listed = [{"id": "gpt-4.1", "label": "gpt-4.1"}]

    result = cat.with_current(listed, "gpt-4.1")

    assert [m["id"] for m in result] == ["gpt-4.1"]


def test_blanks_and_repeats_do_not_become_options():
    """Several purposes can pin the same model, and most pin none. Neither may
    reach the dropdown as an entry."""
    result = cat.with_current([], "gpt-a", "gpt-a", None, "", "   ")

    assert [m["id"] for m in result] == ["gpt-a"]
