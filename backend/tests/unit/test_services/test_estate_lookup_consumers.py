"""A guard on the event that expires backlog 18's reasoning.

The log store's `verified_ok` is promoted on **collector output**, and that
is defended by collection evidence being a *superset* of what an api ping
proves. That holds only because there is currently **no api-side user-facing
OpenSearch query**: the sole `search_all` caller is
`alert_log_context_service`, reached only from `alert_body_task` and
`alert_log_followup_task`, and the api's only contact with the cluster is
`ping()` in `GET /admin/opensearch-health`.

`estate_lookup_service` already calls `_request` and has **no consumer**. The
day it gets an API route the superset dies: the ping becomes the sole witness
for the api path, neither warrant subsumes the other, and a card showing only
`collector_output` makes a narrower claim than it appears to — the worker can
be answering while an analyst's on-demand lookup fails.

Whoever wires that route will not be reading backlog 18. So this fails on
that event and sends them there, which is the difference between a control
and a note — the lesson from the seam list the same morning.
"""
from __future__ import annotations

import pathlib
import re

#: A *call* to the client's two read methods, not a prose mention of one.
_SEARCH_ALL_CALL = re.compile(r"\bsearch_all\s*\(")
_COUNT_CALL = re.compile(r"\.count\s*\(")

#: Reaching a module: importing it, or calling its entry point. **Not naming
#: it.** Every arm of this test has now been caught matching a docstring or a
#: comment that merely mentioned the thing it guards — `search_all` on
#: 2026-12-17, then `prevalence_service` in a playbook comment minutes after
#: that was fixed. A guard whose predicate is a word guards the prose.
_USES_PREVALENCE = re.compile(
    r"prevalence_service\s+import|import\s+prevalence_service|\bhost_prevalence\s*\("
)
#: Reaching the gathering stage means reaching the part of it that *queries*.
#:
#: This matched any `context_gathering` import until 2026-12-28, when the
#: analysis loop began reading `playbook.PLAYBOOK` and `playbook.TEMPLATES` to
#: put the playbook's questions in words on the run's page. Those are static
#: tables; reading them sends nothing anywhere. The guard fired anyway, on an
#: import, which is the failure its sibling above already documents — "a guard
#: that cannot tell a reference from a call fires on documentation, and a
#: guard that fires on documentation gets relaxed rather than read."
#:
#: So this names the modules that hold the network: `loop` (whose `gather()`
#: is the entry point), `live_registry` (which resolves a tenant to a source)
#: and the two sources themselves. `playbook`, `event_fields` and `projection`
#: are data and shaping, and importing them is not a query. A caller that
#: imports `playbook` and then calls `gather` still trips this, because
#: `gather` cannot be reached without importing one of the named modules.
#:
#: Matching a bare `gather(` as well was tried and removed in the same sitting:
#: it matched `asyncio.gather(` in two email modules, which is the same
#: reference-versus-call mistake one line up. The import is the call's only
#: door, so watching the door is enough.
_USES_GATHERING = re.compile(
    r"context_gathering\s+import\s+[^\n]*\b(?:loop|live_registry|siem_source|falcon_source)\b|"
    r"from\s+app\.services\.context_gathering\.(?:loop|live_registry|siem_source|falcon_source)\b"
)

API_DIR = pathlib.Path(__file__).resolve().parents[3] / "app" / "api"
BACKLOG_ITEM = "backlog 18"


def _api_files() -> list[pathlib.Path]:
    return sorted(API_DIR.rglob("*.py"))


def test_the_api_dir_exists_so_this_guard_is_looking_somewhere():
    """Without this, an empty glob passes the guard for the wrong reason."""
    files = _api_files()
    assert files, f"no api modules found under {API_DIR}"
    assert len(files) > 5


#: FIRED AND RETIRED, 2026-10-15.
#:
#: `app/api/email_investigations.py` gained
#: `GET /{run_id}/estate-dns`, the guard below failed naming that file, and
#: the obligation was met rather than allowlisted: the log store now declares
#: `enrichment` and `on_demand` as separate directions, with separate
#: expectations (6h and *none*) and separate admissible warrants
#: (`collector_output` and `api_ping`).
#:
#: What replaces it is the inverse assertion. The original guard watched for
#: an event; once the event has happened, watching for it again is watching
#: for nothing, and a guard that can never fire is worse than no guard because
#: it reads as coverage. So the test below now asserts the *obligation* holds —
#: it fails if someone collapses the directions back to one, or lets
#: collection output promote the api path.
def test_an_api_side_consumer_obliges_two_direction_states():
    """The event happened, so this asserts what it obliged.

    An api-side consumer of the estate lookup exists. From that moment the
    api ping is the sole witness for the api path, neither warrant subsumes
    the other, and a single direction would make a narrower claim than it
    appears to: the worker can be answering while an analyst's on-demand
    lookup fails.
    """
    from app.services import integration_status_service as iss

    consumers = [
        f.name for f in _api_files()
        if "estate_lookup_service" in f.read_text()
        or "estate_client_for" in f.read_text()
    ]
    assert consumers, (
        "no api module reaches the estate lookup any more. If the route was "
        f"removed, the superset argument in {BACKLOG_ITEM} is live again and "
        "the two direction states could be collapsed — but do that "
        "deliberately, not by deleting this test."
    )

    spec = iss.catalogue()["opensearch"]
    assert iss.ENRICHMENT in spec.directions
    assert iss.ON_DEMAND in spec.directions, (
        f"{consumers} query the cluster from the api process, but the log "
        f"store reports only {spec.directions}. One direction cannot describe "
        f"two consumers with different failure modes — see {BACKLOG_ITEM}."
    )
    assert spec.warrant_for_direction(iss.ON_DEMAND) == iss.WARRANT_API_PING, (
        "the on-demand direction accepts collector output as its warrant, "
        "which promotes an api consumer on evidence from the worker"
    )
    assert spec.expectation_for(iss.ON_DEMAND) is None, (
        "the on-demand direction declares a silence interval. An analyst "
        "triggers it or nobody does, so a number manufactures an outage on "
        "every quiet day."
    )


def test_the_worker_is_still_the_only_route_to_the_log_search():
    """Still useful after the superset expired, for a narrower reason.

    The superset argument is gone — the estate route killed it. What this
    now guards is the *scope* of the enrichment direction's warrant: the
    6h expectation and `collector_output` warrant are sized against one
    producer, `alert_log_context_service` writing a row per analysed alert.
    A second `search_all` caller with a different rhythm would make that
    interval a measurement of something else.

    **The predicate is a call, not a mention**, and that distinction cost a
    false positive on 2026-12-17: `opensearch_query_shaping` documents the
    bounds `search_all` owns, in its docstrings, and imports nothing from the
    client. A grep for the bare word reported it as a caller. A guard that
    cannot tell a reference from a call fires on documentation, and a guard
    that fires on documentation gets relaxed rather than read.

    The expected list is this check's own positive control: were the pattern
    tightened until it matched nothing, `callers` would be empty and the
    assertion would fail rather than pass vacuously.
    """
    root = pathlib.Path(__file__).resolve().parents[3] / "app"
    sources = {
        str(f.relative_to(root)): f.read_text()
        for f in root.rglob("*.py") if f.name != "opensearch_client.py"
    }

    callers = sorted(p for p, text in sources.items() if _SEARCH_ALL_CALL.search(text))
    # `alert_analysis_loop` joined on 2026-12-28, and it was weighed against
    # this guard's actual argument rather than appended to its list:
    #
    # * **It runs in the worker.** `run_loop` is called from
    #   `alert_body_investigation_service`, which only the Celery task reaches,
    #   so the superset claim this guard protects — no api-side code queries
    #   the cluster — is intact. An api-side caller would still be the thing
    #   that expires it.
    # * **It produces no enrichment evidence.** The 6h expectation and the
    #   `collector_output` warrant are sized against rows in
    #   `alert_log_context`, and the loop writes none: it reads the cluster to
    #   answer a hypothesis's test and records the answer on the *run*. So it
    #   cannot make that interval a measurement of something else, which is
    #   the specific harm this test guards against.
    # * **Its failures are visible, just not here.** A loop query that fails
    #   becomes an `unanswerable` test on the run, carrying the reason and the
    #   store that was searched. That is a per-run record rather than an
    #   integration state, and it is worth knowing that a cluster answering
    #   log collection while refusing the loop's tests would show green on the
    #   integrations page and honest `unanswerable` rows on every alert.
    #
    # A third caller still has to be argued, which is why this stays a list.
    assert callers == [
        "services/alert_analysis_loop.py",
        "services/alert_log_context_service.py",
    ], (
        f"search_all now has callers beyond the two argued for: "
        f"{callers}. Check whether any of them runs in the api process; if "
        f"so the superset argument in {BACKLOG_ITEM} has expired. Check also "
        f"whether it writes alert_log_context rows; if so the 6h enrichment "
        f"expectation is now sized against more than one producer."
    )

    # `count()` (backlog 55 step 1) is the SECOND route to the same index, and
    # it raises the same question this test exists to ask: a caller with its
    # own rhythm makes the 6h interval a measurement of something else. It was
    # added without a caller, so this starts empty and bites when one appears
    # — which is the point, since a guard watching only `search_all` would
    # have let a whole second read path in without a word.
    #
    # Scoped to files that hold a client: `.count(` on its own is SQLAlchemy's
    # `func.count()` in thirty places and would make this unreadable.
    counters = sorted(
        p for p, text in sources.items()
        if _COUNT_CALL.search(text)
        and ("opensearch_client" in text or "safe_client" in text)
    )
    assert counters == ["services/prevalence_service.py"], (
        f"OpenSearchClient.count() now has callers beyond the prevalence "
        f"helper: {counters}. It reads the same indices as search_all, so the "
        f"enrichment direction's 6h expectation and collector_output warrant "
        f"in {BACKLOG_ITEM} are sized against more than one producer. "
        f"Re-derive them, or give the new path its own direction."
    )

    # **A read path with no live caller has no rhythm**, which is the only
    # reason `prevalence_service` is tolerated in the list above. It is
    # reached from exactly one place — `SiemSource.prevalence`, backlog 55
    # step 4 — and that sits inside the gathering stage, which **no module in
    # `app/` invokes**: the loop runs under tests and three scripts only. So
    # the chain produces no rows and cannot be what the 6h interval measures.
    #
    # The condition is guarded in two links rather than asserted in prose,
    # because either one breaking makes the warrant wrong.
    invoked_by = sorted(
        p for p, text in sources.items()
        if p != "services/prevalence_service.py"      # it defines the name
        and _USES_PREVALENCE.search(text)
    )
    assert invoked_by == ["services/context_gathering/siem_source.py"], (
        f"prevalence_service now has callers beyond the gathering stage's "
        f"SIEM source: {invoked_by}. It reads the same indices as the log "
        f"context on a different rhythm, so the enrichment direction's 6h "
        f"expectation and collector_output warrant in {BACKLOG_ITEM} are now "
        f"sized against two producers. Re-derive the interval, or give "
        f"prevalence its own direction in the spec."
    )

    # The second link: WHO reaches the gathering stage. It was dormant, and
    # this assertion was `== []`; it fired on 2026-12-17 when the stage was
    # wired to an analyst-triggered task, which is exactly the moment it
    # existed for.
    #
    # **The 6h expectation stands, re-derived rather than inherited.** The
    # warrant rests on `alert_log_context` rows, one per analysed alert, and
    # that producer is unchanged. The gathering stage is a second producer of
    # the same evidence, but it is triggered by a person opening an alert, so
    # it has no rhythm at all — some days none, some days twenty. A sporadic
    # producer cannot be counted toward a *minimum* interval: it can only make
    # silence less likely, never more, so it cannot loosen the threshold and
    # must not be allowed to prop it up either. If this stage is ever made
    # automatic per ingest it becomes a steady second producer and the
    # expectation genuinely does need re-deriving — which is why this asserts
    # the exact caller set rather than merely allowing any caller through.
    gathering_callers = sorted(
        p for p, text in sources.items()
        if not p.startswith("services/context_gathering/")
        and _USES_GATHERING.search(text)
    )
    assert gathering_callers == ["tasks/deep_investigation_task.py"], (
        f"the gathering stage is reachable from {gathering_callers}, which is "
        f"not the on-demand task alone. It queries the log store through "
        f"SiemSource, and its prevalence templates query it three more times, "
        f"so a caller on the ingest path gives the enrichment direction in "
        f"{BACKLOG_ITEM} a second producer with its own rhythm. Re-derive the "
        f"6h expectation before that ships."
    )
