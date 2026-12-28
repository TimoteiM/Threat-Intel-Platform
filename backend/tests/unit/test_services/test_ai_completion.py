"""The shared completion helper, and the JSON it has to get out of a model.

The parsing tests are not padding. Every shape asserted here is one a model
actually returns, and the alternative to handling them is a caller doing
`json.loads` on the raw text and recording "the model failed" for an answer
that was sitting right there behind a code fence.
"""

from __future__ import annotations

import pytest

from app.services import ai_completion


class TestExtractJson:
    def test_a_bare_object(self):
        assert ai_completion.extract_json('{"a": 1}') == {"a": 1}

    def test_a_fenced_object(self):
        text = 'Here is the answer:\n```json\n{"a": 1}\n```'
        assert ai_completion.extract_json(text) == {"a": 1}

    def test_a_fence_with_no_language(self):
        assert ai_completion.extract_json('```\n{"a": 1}\n```') == {"a": 1}

    def test_prose_before_and_after(self):
        text = 'I considered the evidence.\n{"verdict": "benign"}\nThat is my answer.'
        assert ai_completion.extract_json(text) == {"verdict": "benign"}

    def test_a_top_level_array(self):
        assert ai_completion.extract_json('[{"id": "H1"}]') == [{"id": "H1"}]

    def test_a_nested_object_is_not_clipped_at_the_first_brace(self):
        """`rfind` for the closer, not `find` — the outermost span.

        A model that writes `{"tests": [{"q": "a"}, {"q": "b"}]}` has three
        closing braces, and taking the first would parse a prefix or nothing.
        """
        text = 'answer: {"tests": [{"q": "a"}, {"q": "b"}]}'
        assert ai_completion.extract_json(text) == {
            "tests": [{"q": "a"}, {"q": "b"}]
        }

    def test_not_json_returns_none_rather_than_raising(self):
        """A caller records this as a gap. An exception would make it a crash
        in a loop whose whole job is to continue and say what it could not
        establish."""
        assert ai_completion.extract_json("I could not determine that.") is None

    def test_empty_and_whitespace(self):
        assert ai_completion.extract_json("") is None
        assert ai_completion.extract_json("   \n ") is None

    def test_a_json_literal_that_is_not_a_container(self):
        """`json.loads("null")` succeeds and returns None, which is
        indistinguishable from a parse failure. Asserted so the ambiguity is
        recorded rather than discovered."""
        assert ai_completion.extract_json("null") is None


def _settings_with(monkeypatch, **overrides):
    """The real `Settings`, with named fields overridden.

    **Not** a `Settings` subclass with new defaults: `Settings` is a pydantic
    `BaseSettings` reading this deployment's `.env`, so a subclass declaring
    `openai_api_key: str = ""` still comes back holding the real key, and the
    first version of these tests made live API calls because of it. A default
    is what a field falls back to, and the environment is not a fallback.
    """
    import app.config as config

    real = config.get_settings()
    patched = real.model_copy(update=overrides)
    monkeypatch.setattr(config, "get_settings", lambda: patched)
    return patched


class TestComplete:
    """`complete` is a seam over two provider SDKs. These patch the settings it
    reads, not the SDKs' internals, so a change in how the key is reached is
    visible here."""

    def test_no_provider_configured_raises_rather_than_returning_empty(
        self, monkeypatch
    ):
        """**The reason `ModelUnavailable` exists.**

        Returning `""` would let a caller write "the model found no competing
        hypothesis" when in truth nothing was asked. Absence as a value, in the
        one place this codebase has been bitten by it most.
        """
        _settings_with(monkeypatch, openai_api_key="", anthropic_api_key="")

        with pytest.raises(ai_completion.ModelUnavailable) as caught:
            ai_completion.complete(
                "s", "u", purpose="assistant_alert_analysis", scope="test"
            )
        assert "anthropic" in str(caught.value).lower()

    def test_the_message_names_every_provider_that_failed(self, monkeypatch):
        """So an operator reading a gap can tell a missing key from a 401.

        This platform has had an Anthropic key that was well formed and
        rejected on every call while still reporting as configured; a failure
        message naming only the last provider would have hidden it.
        """
        _settings_with(monkeypatch, openai_api_key="sk-test", anthropic_api_key="")

        def boom(*_a, **_k):
            raise RuntimeError("401 unauthorized")

        import openai

        monkeypatch.setattr(openai, "OpenAI", boom)

        with pytest.raises(ai_completion.ModelUnavailable) as caught:
            ai_completion.complete(
                "s", "u", purpose="assistant_alert_analysis", scope="test"
            )
        message = str(caught.value)
        assert "openai" in message
        assert "401" in message
        assert "anthropic" in message

    def test_an_empty_primary_response_falls_through_to_the_fallback(
        self, monkeypatch
    ):
        """A model that returns nothing has not answered.

        Treating `""` as success is how a silent primary becomes a verdict
        written with no model input at all.
        """
        _settings_with(
            monkeypatch, openai_api_key="sk-test", anthropic_api_key="sk-ant-test"
        )

        class EmptyResponses:
            def create(self, **_k):
                return type("R", (), {"output_text": "   "})()

        class FakeOpenAI:
            def __init__(self, **_k):
                self.responses = EmptyResponses()

        class FakeMessages:
            def create(self, **_k):
                return type(
                    "M", (), {"content": [type("C", (), {"text": "from fallback"})()]}
                )()

        class FakeAnthropic:
            def __init__(self, **_k):
                self.messages = FakeMessages()

        import anthropic
        import openai

        monkeypatch.setattr(openai, "OpenAI", FakeOpenAI)
        monkeypatch.setattr(anthropic, "Anthropic", FakeAnthropic)

        out = ai_completion.complete(
            "s", "u", purpose="assistant_alert_analysis", scope="test"
        )
        assert out == "from fallback"
