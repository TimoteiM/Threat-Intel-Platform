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
