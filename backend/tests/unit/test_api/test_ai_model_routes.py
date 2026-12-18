"""The Settings endpoints for choosing a model per job.

Route registration is asserted against the router, not over HTTP: auth runs
before routing in this app, so a bogus path and an unregistered one both answer
401 and a status code cannot tell them apart. That mistake has produced three
wrong "not registered" conclusions here before.
"""

from __future__ import annotations

import asyncio
import os

os.environ.setdefault("OPENAI_API_KEY", "test-key")

import pytest

from app.api import admin
from app.api.router import api_router


@pytest.fixture(autouse=True)
def _no_provider_calls(monkeypatch):
    """Keep the provider model lists out of the unit suite.

    The GET asks each vendor for its models, which is a real outbound HTTP
    call. Left alone these fourteen tests took 11.1s instead of 4.0s and made
    the suite depend on the internet and on a credential being valid. The
    catalogue has its own tests; here it is stubbed so the assertions are about
    the endpoint.
    """
    from app.services import ai_model_catalogue

    ai_model_catalogue._CACHE.clear()
    monkeypatch.setitem(
        ai_model_catalogue._FETCHERS, "openai",
        lambda _s: ([{"id": "gpt-env", "label": "gpt-env"},
                     {"id": "gpt-4.1", "label": "gpt-4.1"}], None),
    )
    monkeypatch.setitem(
        ai_model_catalogue._FETCHERS, "anthropic",
        lambda _s: ([{"id": "claude-env", "label": "Claude Env"}], None),
    )
    yield
    ai_model_catalogue._CACHE.clear()


def _routes():
    """Every leaf route, walking the `_IncludedRouter` wrappers.

    `api_router.routes` holds wrappers with no `.path`, so filtering it
    directly matches nothing and silently reports a route as missing.
    """
    def walk(router):
        for route in router.routes:
            inner = getattr(route, "original_router", None)
            if inner is not None:
                yield from walk(inner)
            else:
                yield route

    return list(walk(api_router))


def test_the_three_routes_are_registered():
    found = {
        (tuple(sorted(getattr(r, "methods", []) or [])), getattr(r, "path", ""))
        for r in _routes()
    }
    assert (("GET",), "/api/admin/ai-models") in found
    assert (("PUT",), "/api/admin/ai-models/{purpose}") in found
    assert (("DELETE",), "/api/admin/ai-models/{purpose}") in found


def test_no_sibling_catch_all_can_swallow_them():
    """The control. A `GET /api/admin/{something}` declared before these would
    match the literal path instead — which is exactly how the submission
    tenants route returned "Invalid run id format" for a month."""
    catch_alls = [
        getattr(r, "path", "")
        for r in _routes()
        if getattr(r, "path", "").startswith("/api/admin/{")
    ]
    assert catch_alls == [], f"a catch-all shadows the admin routes: {catch_alls}"


# --- the read ---------------------------------------------------------------


class _Settings:
    openai_api_key = "k"
    anthropic_api_key = ""
    openai_model = "gpt-env"
    anthropic_model = "claude-env"


class _DB:
    def __init__(self, rows=()):
        self._rows = list(rows)
        self.committed = False
        self.added = []

    async def execute(self, _stmt):
        rows = self._rows

        class _Result:
            def scalars(self):
                return rows

            def scalar_one_or_none(self):
                return rows[0] if rows else None

        return _Result()

    async def commit(self):
        self.committed = True

    def add(self, row):
        self.added.append(row)


class _Row:
    def __init__(self, purpose, vendor, model=None):
        self.purpose = purpose
        self.vendor = vendor
        self.model = model
        self.updated_by = None
        self.updated_at = None


def _get(db, monkeypatch):
    monkeypatch.setattr(admin, "get_settings", lambda: _Settings())
    return asyncio.run(admin.get_ai_model_assignments(db))


def test_every_job_is_listed_with_what_answers_it_now(monkeypatch):
    payload = _get(_DB(), monkeypatch)

    from app.services import ai_model_registry as registry

    assert len(payload["purposes"]) == len(registry.PURPOSES)
    first = payload["purposes"][0]
    # The choice and its consequence are separate fields: a page that only
    # showed the effective model could not distinguish "chosen" from "default".
    assert first["assigned_vendor"] is None
    assert first["assigned_model"] is None
    assert first["effective"]["model"] == "gpt-env"
    assert first["effective"]["source"] == registry.FROM_ENV


def test_an_unconfigured_vendor_is_reported_as_such(monkeypatch):
    """Anthropic has no key in `_Settings`. It is still listed — so the page can
    say "set ANTHROPIC_API_KEY to use this" — but never as configured."""
    payload = _get(_DB(), monkeypatch)

    vendors = {v["key"]: v for v in payload["vendors"]}
    assert vendors["openai"]["configured"] is True
    assert vendors["anthropic"]["configured"] is False
    # The env var names, so the page can name what to set rather than making
    # the reader guess the spelling.
    assert vendors["anthropic"]["key_env"] == "ANTHROPIC_API_KEY"
    assert payload["any_vendor_configured"] is True


def test_a_stored_choice_is_shown_as_stored(monkeypatch):
    payload = _get(_DB([_Row("case_story", "openai", "gpt-chosen")]), monkeypatch)

    row = next(p for p in payload["purposes"] if p["key"] == "case_story")
    assert row["assigned_vendor"] == "openai"
    assert row["assigned_model"] == "gpt-chosen"
    assert row["effective"]["model"] == "gpt-chosen"
    assert row["effective"]["source"] == "assignment"


def test_an_unpriced_model_is_flagged(monkeypatch):
    """Choosing a model silently changes what the cost page can tell you: an id
    with no rate is metered as an unpriced call and contributes no money to any
    total. A guessed rate would be worse, so the honest move is to say the
    number will be missing."""
    payload = _get(_DB([_Row("case_story", "openai", "gpt-nobody-priced")]), monkeypatch)

    row = next(p for p in payload["purposes"] if p["key"] == "case_story")
    assert row["priced"] is False

    # The control: a model that IS in the built-in table reports priced.
    #
    # This needs a settings object with an Anthropic key. Written first without
    # one, it failed — correctly: with no ANTHROPIC_API_KEY the resolution
    # falls back to OpenAI, so `priced` was describing `gpt-env` and never saw
    # the Anthropic id at all. The flag reports the model that would actually
    # run, which is the whole point of reading it off the resolution.
    from app.services.ai_cost_service import ANTHROPIC_PRICES

    class _Both(_Settings):
        anthropic_api_key = "k"

    monkeypatch.setattr(admin, "get_settings", lambda: _Both())
    known = next(iter(ANTHROPIC_PRICES))
    payload2 = asyncio.run(
        admin.get_ai_model_assignments(_DB([_Row("case_story", "anthropic", known)]))
    )
    row2 = next(p for p in payload2["purposes"] if p["key"] == "case_story")
    assert row2["effective"]["model"] == known
    assert row2["priced"] is True


def test_the_screenshot_job_offers_only_openai(monkeypatch):
    payload = _get(_DB(), monkeypatch)

    row = next(p for p in payload["purposes"] if p["key"] == "screenshot_form_detection")
    assert row["vendors"] == ["openai"]
    # The control: an unrestricted job offers both.
    other = next(p for p in payload["purposes"] if p["key"] == "case_story")
    assert set(other["vendors"]) == {"openai", "anthropic"}


# --- the write --------------------------------------------------------------


class _Request:
    def __init__(self, identity):
        self.state = type("S", (), {"identity": identity})()


def _put(purpose, body, identity, db=None, monkeypatch=None):
    monkeypatch.setattr(admin, "get_settings", lambda: _Settings())
    return asyncio.run(
        admin.set_ai_model_assignment(
            purpose, db or _DB(), body=body, request=_Request(identity)
        )
    )


def test_changing_a_model_needs_a_signed_in_person(monkeypatch):
    """It changes what every future report on this deployment is written by —
    the same reason re-analysis is gated. An API key is not a person."""
    from fastapi import HTTPException

    for identity in (None, {"kind": "api_key", "username": "ingest"}):
        with pytest.raises(HTTPException) as caught:
            _put("case_story", {"vendor": "openai"}, identity, monkeypatch=monkeypatch)
        assert caught.value.status_code == 403


def test_a_signed_in_person_may_change_it(monkeypatch):
    """The complement, and the test that makes the refusals above mean
    something: six refusal tests once passed while the thing refused everybody."""
    db = _DB()
    result = _put(
        "case_story", {"vendor": "openai", "model": "gpt-chosen"},
        {"kind": "user", "username": "tim"}, db=db, monkeypatch=monkeypatch,
    )

    assert result["assigned_model"] == "gpt-chosen"
    assert result["updated_by"] == "tim"
    assert db.committed is True
    assert len(db.added) == 1


def test_an_unknown_job_or_vendor_is_refused(monkeypatch):
    from fastapi import HTTPException

    user = {"kind": "user", "username": "tim"}
    with pytest.raises(HTTPException) as bad_purpose:
        _put("no_such_job", {"vendor": "openai"}, user, monkeypatch=monkeypatch)
    assert bad_purpose.value.status_code == 404

    with pytest.raises(HTTPException) as bad_vendor:
        _put("case_story", {"vendor": "cohere"}, user, monkeypatch=monkeypatch)
    assert bad_vendor.value.status_code == 400


def test_a_model_id_that_contradicts_its_vendor_is_refused(monkeypatch):
    """The provider is chosen from the id's prefix when the call is made, so a
    `claude-` id stored under OpenAI is a row whose vendor column and actual
    behaviour disagree. Refused rather than silently re-routed."""
    from fastapi import HTTPException

    with pytest.raises(HTTPException) as caught:
        _put(
            "case_story", {"vendor": "openai", "model": "claude-opus-5-5"},
            {"kind": "user", "username": "tim"}, monkeypatch=monkeypatch,
        )
    assert caught.value.status_code == 400
    assert "have to agree" in caught.value.detail


def test_a_job_that_cannot_run_on_a_vendor_refuses_the_assignment(monkeypatch):
    """Storing it would make Settings show a model the code ignores."""
    from fastapi import HTTPException

    with pytest.raises(HTTPException) as caught:
        _put(
            "screenshot_form_detection", {"vendor": "anthropic"},
            {"kind": "user", "username": "tim"}, monkeypatch=monkeypatch,
        )
    assert caught.value.status_code == 400
    assert "cannot run on" in caught.value.detail


def test_a_blank_model_stores_null_rather_than_an_empty_string(monkeypatch):
    """Null means "this vendor's configured model", which is a real
    instruction. An empty string would be a third state nothing reads."""
    result = _put(
        "case_story", {"vendor": "anthropic", "model": "   "},
        {"kind": "user", "username": "tim"}, monkeypatch=monkeypatch,
    )

    assert result["assigned_model"] is None


def test_clearing_deletes_the_row_rather_than_pinning_the_default(monkeypatch):
    """Different states: a job with no row follows OPENAI_MODEL wherever it
    goes; a job pinned to today's value of it does not."""
    monkeypatch.setattr(admin, "get_settings", lambda: _Settings())
    db = _DB([_Row("case_story", "anthropic", "claude-opus-5-5")])

    result = asyncio.run(
        admin.clear_ai_model_assignment(
            "case_story", db, request=_Request({"kind": "user", "username": "tim"})
        )
    )

    assert result["cleared"] is True
    assert result["effective"]["source"] != "assignment"
    assert db.committed is True


# --- the model list the dropdown is built from ------------------------------


def test_each_vendor_carries_the_models_it_will_accept(monkeypatch):
    """Chosen from a list rather than typed: a model id typed by hand is a typo
    waiting to reach production. The list is the provider's own answer."""
    payload = _get(_DB(), monkeypatch)

    vendors = {v["key"]: v for v in payload["vendors"]}
    assert [m["id"] for m in vendors["openai"]["models"]] == ["gpt-env", "gpt-4.1"]
    assert vendors["openai"]["models_reason"] is None

    # `_Settings` has no Anthropic key, so its fetcher never runs — the list is
    # empty and names the variable to set. Written first expecting the stubbed
    # display name, which was wrong: an unset key short-circuits before the
    # provider is asked anything, and that is the right order.
    assert "ANTHROPIC_API_KEY" in vendors["anthropic"]["models_reason"]
    # Even so, the model actually in use stays selectable.
    assert [m["id"] for m in vendors["anthropic"]["models"]] == ["claude-env"]


def test_a_display_name_is_used_where_the_provider_gives_one(monkeypatch):
    """Anthropic returns a human name, OpenAI does not — which is why `label`
    is a separate field rather than the id reused for both."""
    class _Both(_Settings):
        anthropic_api_key = "k"

    monkeypatch.setattr(admin, "get_settings", lambda: _Both())
    payload = asyncio.run(admin.get_ai_model_assignments(_DB()))

    anthropic = next(v for v in payload["vendors"] if v["key"] == "anthropic")
    assert anthropic["models_reason"] is None
    assert anthropic["models"][0]["label"] == "Claude Env"
    assert anthropic["models"][0]["id"] == "claude-env"


def test_the_model_in_use_is_always_offered_even_if_unlisted(monkeypatch):
    """A pinned id the vendor no longer lists must still appear, or the
    dropdown silently drops the value in use and the first save changes the
    model by accident."""
    payload = _get(_DB([_Row("case_story", "openai", "gpt-retired")]), monkeypatch)

    openai_models = next(v for v in payload["vendors"] if v["key"] == "openai")["models"]
    ids = [m["id"] for m in openai_models]
    assert "gpt-retired" in ids
    assert ids[0] == "gpt-retired", "the unlisted model in use is offered first"
    assert "not listed" in openai_models[0]["label"]


def test_a_provider_that_cannot_be_listed_reports_why(monkeypatch):
    """The UI falls back to a text field on this, so an outage or a rejected
    key never makes a model unchangeable."""
    from app.services import ai_model_catalogue

    def _reject(_s):
        raise RuntimeError("Error code: 401 - invalid x-api-key")

    monkeypatch.setitem(ai_model_catalogue._FETCHERS, "anthropic", _reject)
    ai_model_catalogue._CACHE.clear()

    # A key must be present for the fetcher to run at all: an unset key is
    # refused earlier, with a different and correct reason.
    class _Both(_Settings):
        anthropic_api_key = "k"

    monkeypatch.setattr(admin, "get_settings", lambda: _Both())
    payload = asyncio.run(admin.get_ai_model_assignments(_DB()))

    anthropic = next(v for v in payload["vendors"] if v["key"] == "anthropic")
    assert anthropic["models"] == [] or all(
        "not listed" in m["label"] for m in anthropic["models"]
    )
    assert "rejected the configured API key" in anthropic["models_reason"]
    # The control: the other provider is unaffected.
    openai = next(v for v in payload["vendors"] if v["key"] == "openai")
    assert openai["models_reason"] is None
    assert len(openai["models"]) >= 2
