"""The submission form's tenant list: registered, and ahead of the catch-all.

`GET /api/alert-investigations/{run_id}` is a catch-all. A new `GET
/tenants` registered after it is matched as a run id, so the endpoint 404s or
422s while looking perfectly present in the source — the failure mode this
codebase calls a silent registry, and one that no amount of reading the
handler reveals.

Over HTTP this cannot be checked from outside: the deployment's auth returns
401 for a bogus path as readily as for a real one, so the status code carries
no information about registration. Measured 2026-12-17 — `/api/no-such-thing-
at-all` answers 401 too. So the check is made against the router.
"""

from __future__ import annotations

import os

os.environ.setdefault("OPENAI_API_KEY", "test-key")

from app.api.router import api_router

LIST = "/api/alert-investigations/tenants"
CATCH_ALL = "/api/alert-investigations/{run_id}"


def _underlying():
    """Routes behind FastAPI's `_IncludedRouter` wrappers.

    `api_router.routes` holds wrappers, not routes, so filtering it on
    `.path` silently matches nothing. Same helper as
    `test_indicator_lookup_route`, whose docstring records three wrong
    "not registered" conclusions drawn from the wrapper list.
    """
    for wrapper in api_router.routes:
        inner = getattr(wrapper, "original_router", None)
        for route in getattr(inner, "routes", []):
            yield route


def test_the_submission_tenant_list_is_registered():
    paths = {r.path for r in _underlying()}
    assert LIST in paths, (
        "the handler exists but no router includes it, so the form's tenant "
        "dropdown would be permanently empty"
    )


def test_it_is_registered_before_the_run_id_catch_all():
    """The ordering, not just the presence.

    Both routes can exist and the wrong one still win: FastAPI matches in
    registration order, so `/{run_id}` declared first swallows the literal
    path.
    """
    order = [r.path for r in _underlying()]
    assert order.index(LIST) < order.index(CATCH_ALL)


def test_a_literal_get_resolves_to_the_list_and_not_the_catch_all():
    """What the consumer actually hits.

    The two tests above are about declarations; this one asks the router the
    question the browser asks, which is the only one that decides.
    """
    first = next(
        r for r in _underlying()
        if "GET" in (r.methods or set()) and r.path_regex.match(LIST)
    )
    assert first.path == LIST


def test_the_catch_all_would_otherwise_have_matched_it():
    """The positive control.

    Without this, the test above passes in a world where `/{run_id}` does not
    match `/tenants` at all — and then it is asserting nothing. The catch-all
    *does* match the literal path, which is exactly why the order matters.
    """
    catch_all = next(
        r for r in _underlying()
        if r.path == CATCH_ALL and "GET" in (r.methods or set())
    )
    assert catch_all.path_regex.match(LIST), (
        "if the catch-all no longer matches this path, the ordering test has "
        "stopped testing anything and should be re-derived"
    )


# ─── The filter's options are not all submission targets ───


def test_the_unassigned_sentinel_is_not_offered_as_a_client():
    """`__unassigned__` is a filter value — the runs that name nobody.

    The submission list is built from `_selectable_tenants`, which answers the
    *filter's* question, and the filter has this extra option. Offered here it
    would be submittable, and `_provision_tenant` mints a tenant row for any
    id an alert names — so the first analyst to pick it would create a
    customer called `__unassigned__`.

    Exercised through the handler with both of its sources replaced, rather
    than by grepping it for the sentinel's name: the handler's own comment
    names the sentinel, so a source check would keep passing after the filter
    itself was deleted.
    """
    import asyncio

    from app.api import alert_investigations as ai
    from app.services import tenant_scope

    async def fake_selectable(_db, _request):
        return [
            {"tenant_id": "c00", "name": "C00", "status": "active", "run_count": 3},
            {"tenant_id": tenant_scope.UNASSIGNED, "name": "Unassigned",
             "status": "active", "run_count": 9},
        ]

    async def fake_matrix(_db, *, scope):  # noqa: ARG001
        return {"cells": {"c00": {"opensearch": {"configured": True,
                                                 "overall": "verified_ok"}}}}

    original_selectable = ai._selectable_tenants
    original_matrix = None
    from app.services import integration_status_service as integrations
    original_matrix = integrations.matrix
    ai._selectable_tenants = fake_selectable
    integrations.matrix = fake_matrix
    try:
        out = asyncio.run(ai.selectable_tenants_for_submission(None, None))
    finally:
        ai._selectable_tenants = original_selectable
        integrations.matrix = original_matrix

    ids = [t["tenant_id"] for t in out["tenants"]]
    assert tenant_scope.UNASSIGNED not in ids, (
        "the sentinel is selectable again, and submitting to it would mint a "
        "customer row called __unassigned__"
    )
    # The positive control: the real client it was listed beside survived, so
    # this is a filter and not an empty answer.
    assert ids == ["c00"]
    assert out["tenants"][0]["siem_query"] is True


def test_a_client_with_no_tools_is_listed_and_says_so():
    """The case the request is actually about: an alert for a client with
    nothing configured must still be submittable.

    `siem_query` false is what the form reads to tell the analyst the alert
    will be investigated from its body alone — so it must be present and
    false, not missing. A missing key reads as unknown, and the form would
    show nothing rather than say what will happen.
    """
    import asyncio

    from app.api import alert_investigations as ai
    from app.services import integration_status_service as integrations

    async def fake_selectable(_db, _request):
        return [{"tenant_id": "c1004", "name": "C1004", "status": "active",
                 "run_count": 111}]

    async def fake_matrix(_db, *, scope):  # noqa: ARG001
        return {"cells": {"c1004": {"opensearch": {"configured": False,
                                                   "overall": "not_configured"}}}}

    original_selectable, original_matrix = ai._selectable_tenants, integrations.matrix
    ai._selectable_tenants = fake_selectable
    integrations.matrix = fake_matrix
    try:
        out = asyncio.run(ai.selectable_tenants_for_submission(None, None))
    finally:
        ai._selectable_tenants = original_selectable
        integrations.matrix = original_matrix

    [entry] = out["tenants"]
    assert entry["siem_query"] is False
    assert entry["tools"] == []
    assert out["tools_available"] is True


def test_a_broken_tool_grid_still_lists_the_clients():
    """The tool column is advisory; the choice is not.

    If the grid cannot be built the analyst must still be able to name a
    client, and must be told the tools column is missing — an empty column
    reads as "this client has no tools", a different claim from "we could not
    find out".
    """
    import asyncio

    from app.api import alert_investigations as ai
    from app.services import integration_status_service as integrations

    async def fake_selectable(_db, _request):
        return [{"tenant_id": "c00", "name": "C00", "status": "active",
                 "run_count": 3}]

    async def exploding_matrix(_db, *, scope):  # noqa: ARG001
        raise RuntimeError("catalogue unavailable")

    original_selectable, original_matrix = ai._selectable_tenants, integrations.matrix
    ai._selectable_tenants = fake_selectable
    integrations.matrix = exploding_matrix
    try:
        out = asyncio.run(ai.selectable_tenants_for_submission(None, None))
    finally:
        ai._selectable_tenants = original_selectable
        integrations.matrix = original_matrix

    assert [t["tenant_id"] for t in out["tenants"]] == ["c00"]
    assert out["tools_available"] is False
    assert out["tools_unavailable_reason"]
    # And it must NOT claim the client has no SIEM, which is the wrong half of
    # the absence to report.
    assert "siem_query" not in out["tenants"][0]
