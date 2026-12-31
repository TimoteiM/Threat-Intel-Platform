"""One alert's correlation graph.

The three distinctions the drawing carries are the whole point of it, and each
one is a way the picture can lie:

* a neighbour's finding read as this alert's,
* another tenant's alerts drawn onto this customer's page,
* a bounded read presented as a complete picture.

Measured on the estate while this was built: of 132 runs in the last 30 days,
124 have at least one same-host neighbour inside ±24h, p50 45 of them — so the
neighbour path is the normal case, not the exception, and the anchor split is
load-bearing. On the control run (LABORATORVM002, 57 neighbours) the graph
draws 46 nodes of which 4 are the anchor's.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any

import pytest

from app.services import alert_correlation_graph_service as svc

ANCHOR_AT = datetime(2026, 12, 16, 12, 0, 0, tzinfo=timezone.utc)


@dataclass
class _Run:
    id: Any = field(default_factory=uuid.uuid4)
    entity_host: str | None = "LABORATORVM002"
    entity_user: str | None = "nt authority\\system"
    tenant_id: str | None = "c1004"
    event_time: datetime | None = ANCHOR_AT
    created_at: datetime | None = ANCHOR_AT
    source_severity: int | None = 75
    detection_name: str | None = "Repeated injection-capable access by process"
    detection_rule_id: str | None = "102249"
    title: str | None = "Injection-capable access"
    overall_verdict: str | None = "benign"
    result_json: dict[str, Any] | None = None


class _FakeDB:
    """Records the SELECT it is handed and replays a fixed neighbour list."""

    def __init__(self, rows: list[_Run] | None = None):
        self.rows = rows or []
        self.statements: list[Any] = []

    async def execute(self, statement, *_a, **_kw):
        self.statements.append(statement)
        rows = self.rows

        class _Result:
            def scalars(self_inner):
                class _Scalars:
                    def all(self_inner2):
                        return list(rows)

                return _Scalars()

        return _Result()

    @property
    def sql(self) -> str:
        """The statements with their values in them.

        Rendering the bound values matters: `str(statement)` prints
        `tenant_id = :tenant_id_1` and `tenant_id IS NULL` both as text
        containing "tenant_id", so asserting on the column name alone passes
        whichever branch ran. The first version of the tenant test did exactly
        that and missed a mutation that dropped the pin entirely.
        """
        return " ".join(
            str(s.compile(compile_kwargs={"literal_binds": True}))
            for s in self.statements
        )


def _neighbour(minutes: int, severity: int | None, **over) -> _Run:
    return _Run(
        event_time=ANCHOR_AT + timedelta(minutes=minutes),
        source_severity=severity,
        **over,
    )


# --- which alerts count as neighbours ----------------------------------------


@pytest.mark.asyncio
async def test_the_most_severe_neighbours_are_read_first():
    """The budget is spent on severity, then on nearness in time. A noisy host
    draws the part that matters rather than the first sixty rows."""
    rows = [
        _neighbour(-600, 40),
        _neighbour(5, 94),
        _neighbour(-3, 75),
        _neighbour(400, 94),
    ]
    db = _FakeDB(rows)
    read, considered = await svc.related_runs(db, _Run(), limit=3)
    assert considered == 4
    assert [r.source_severity for r in read] == [94, 94, 75]
    # Between the two 94s, the nearer one in time.
    assert read[0].event_time == ANCHOR_AT + timedelta(minutes=5)


@pytest.mark.asyncio
async def test_the_population_is_reported_beside_the_sample():
    """A graph drawn from a sample that does not say so is a claim about what
    was not seen. Measured: limit 10 against 57 neighbours."""
    db = _FakeDB([_neighbour(i, 50) for i in range(57)])
    read, considered = await svc.related_runs(db, _Run(), limit=10)
    assert len(read) == 10
    assert considered == 57


@pytest.mark.asyncio
async def test_neighbours_are_pinned_to_the_anchor_tenant():
    """An unpinned host-name match on a shared hostname would draw another
    customer's alerts onto this customer's page. This is the dangerous
    direction, so it is asserted on the statement rather than on the result —
    a fake that returns one tenant's rows cannot fail an unpinned query."""
    db = _FakeDB([])
    await svc.related_runs(db, _Run(tenant_id="c1004"))
    sql = db.sql
    assert "tenant_id = 'c1004'" in sql
    assert "tenant_id IS NULL" not in sql


@pytest.mark.asyncio
async def test_a_run_with_no_tenant_does_not_match_every_tenant():
    """No tenant on the anchor is not "every tenant". The complement of the
    test above: the clause must still be there, as an IS NULL."""
    db = _FakeDB([])
    await svc.related_runs(db, _Run(tenant_id=None))
    sql = db.sql
    assert "tenant_id IS NULL" in sql
    # And the host is still pinned, so "no tenant" never widens to "any host".
    assert "entity_host = 'LABORATORVM002'" in sql


@pytest.mark.asyncio
async def test_the_window_is_built_on_the_recorded_event_time():
    db = _FakeDB([])
    await svc.related_runs(db, _Run(), hours=6)
    sql = db.sql
    assert "event_time >=" in sql and "event_time <=" in sql
    assert "entity_host" in sql


@pytest.mark.asyncio
async def test_a_run_with_no_host_has_no_neighbours_rather_than_all_of_them():
    """The host is what makes a neighbour a neighbour. Without one the only
    safe answer is none — a hostless query would match the whole tenant."""
    db = _FakeDB([_neighbour(1, 90)])
    read, considered = await svc.related_runs(db, _Run(entity_host=None))
    assert (read, considered) == ([], 0)
    assert db.statements == []


@pytest.mark.asyncio
async def test_a_run_with_no_time_falls_back_to_when_it_was_created():
    """`event_time` is absent on a fraction of runs. The row still has a
    created_at, and a window around that is better than no graph."""
    db = _FakeDB([])
    read, considered = await svc.related_runs(
        db, _Run(event_time=None, created_at=ANCHOR_AT)
    )
    assert (read, considered) == ([], 0)
    assert db.statements, "a created_at is enough to anchor a window"


@pytest.mark.asyncio
async def test_a_run_with_neither_clock_is_not_windowed_at_all():
    db = _FakeDB([_neighbour(1, 90)])
    read, considered = await svc.related_runs(
        db, _Run(event_time=None, created_at=None)
    )
    assert (read, considered) == ([], 0)
    assert db.statements == []


# --- whose observation is it -------------------------------------------------


def _graph_with(anchor_id: str, other_id: str) -> dict[str, Any]:
    return {
        "nodes": [
            {"id": "host:h", "kind": "host", "label": "h",
             "witnesses": [{"run_id": anchor_id}, {"run_id": other_id}]},
            {"id": "process:p", "kind": "process", "label": "p",
             "witnesses": [{"run_id": anchor_id}]},
            {"id": "technique:T1574.001", "kind": "technique", "label": "T1574.001",
             "witnesses": [{"run_id": other_id}]},
        ],
        "edges": [
            {"source": "host:h", "target": "process:p", "kind": "runs"},
            {"source": "host:h", "target": "technique:T1574.001", "kind": "claimed"},
        ],
    }


def test_a_node_says_whether_this_alert_saw_it():
    """Without this the graph answers "what is on this host" when the page
    asked "what did this alert touch", and a neighbour's finding reads as this
    alert's."""
    anchor, other = str(uuid.uuid4()), str(uuid.uuid4())
    graph = _graph_with(anchor, other)
    svc._mark_origin(graph, anchor)
    flags = {n["id"]: n["anchor"] for n in graph["nodes"]}
    assert flags == {
        "host:h": True,
        "process:p": True,
        "technique:T1574.001": False,
    }


def test_each_witness_says_so_individually_too():
    """The host node on the control run carries 58 witnesses. A single flag on
    the node cannot show which of them was this alert."""
    anchor, other = str(uuid.uuid4()), str(uuid.uuid4())
    graph = _graph_with(anchor, other)
    svc._mark_origin(graph, anchor)
    host = next(n for n in graph["nodes"] if n["id"] == "host:h")
    assert [w["anchor"] for w in host["witnesses"]] == [True, False]


def test_an_edge_into_a_neighbours_node_is_not_this_alerts_edge():
    """An edge from a node this alert saw to one it did not is the neighbour's
    statement, not a connection this alert established."""
    anchor, other = str(uuid.uuid4()), str(uuid.uuid4())
    graph = _graph_with(anchor, other)
    svc._mark_origin(graph, anchor)
    by_target = {e["target"]: e["anchor"] for e in graph["edges"]}
    assert by_target == {"process:p": True, "technique:T1574.001": False}


# --- the whole graph ---------------------------------------------------------


def _stub_dependencies(monkeypatch, graph: dict[str, Any], *, seen: dict):
    async def _graph_for_runs(db, run_ids, **_kw):
        seen["run_ids"] = list(run_ids)
        out = dict(graph)
        out["coverage"] = {"alerts_read": len(list(run_ids)), "alerts_dropped": 0,
                           "entity_rows_read": 7,
                           "ranked_by": "the severity each alert's own source states"}
        return out

    async def _criticality_for(db, hosts):
        seen["hosts"] = list(hosts)
        return {}

    async def _pivots_for(db, keys, *, exclude_runs=()):
        seen["pivot_keys"] = list(keys)
        seen["pivot_excluded"] = list(exclude_runs)
        return {"host:h": 56}

    monkeypatch.setattr(svc, "graph_for_runs", _graph_for_runs)
    monkeypatch.setattr(svc, "criticality_for", _criticality_for)
    monkeypatch.setattr(svc, "pivots_for", _pivots_for)


@pytest.mark.asyncio
async def test_the_anchor_run_is_always_read_first(monkeypatch):
    anchor = _Run()
    neighbours = [_neighbour(1, 90), _neighbour(2, 80)]
    seen: dict[str, Any] = {}
    _stub_dependencies(
        monkeypatch, _graph_with(str(anchor.id), str(neighbours[0].id)), seen=seen
    )
    await svc.build_correlation_graph(_FakeDB(neighbours), anchor)
    assert seen["run_ids"][0] == anchor.id
    assert len(seen["run_ids"]) == 3


@pytest.mark.asyncio
async def test_this_alert_only_reads_no_neighbours_at_all(monkeypatch):
    """`scope=alert` is what an analyst uses to see what this alert alone
    establishes. On the control run it narrows 46 nodes to the 4 the anchor
    witnessed."""
    anchor = _Run()
    seen: dict[str, Any] = {}
    _stub_dependencies(monkeypatch, _graph_with(str(anchor.id), "other"), seen=seen)
    db = _FakeDB([_neighbour(1, 90)])
    graph = await svc.build_correlation_graph(db, anchor, scope="alert")
    assert seen["run_ids"] == [anchor.id]
    assert graph["related"] == []
    assert db.statements == [], "no neighbour query is run at all"
    assert graph["coverage"]["scope_note"]


@pytest.mark.asyncio
async def test_an_unknown_scope_is_refused_rather_than_widened(monkeypatch):
    """Defaulting to `all` would answer a wider question than was asked."""
    seen: dict[str, Any] = {}
    _stub_dependencies(monkeypatch, _graph_with("a", "b"), seen=seen)
    with pytest.raises(ValueError, match="unknown scope"):
        await svc.build_correlation_graph(_FakeDB([]), _Run(), scope="everything")


@pytest.mark.asyncio
async def test_the_store_coverage_survives_rather_than_being_replaced(monkeypatch):
    """`graph_for_runs` writes `alerts_dropped` here and the draw summary reads
    it. Replacing the dict would silence the "incomplete drawing" sentence on
    exactly the graphs that need it."""
    seen: dict[str, Any] = {}
    _stub_dependencies(monkeypatch, _graph_with("a", "b"), seen=seen)
    graph = await svc.build_correlation_graph(_FakeDB([]), _Run(), hours=6)
    coverage = graph["coverage"]
    assert coverage["entity_rows_read"] == 7
    assert coverage["alerts_dropped"] == 0
    assert coverage["window_hours"] == 6


@pytest.mark.asyncio
async def test_the_neighbours_left_out_are_counted(monkeypatch):
    """Two budgets, both reported: `not_read` is what this service never handed
    over, `alerts_dropped` what the store dropped from what it was given."""
    seen: dict[str, Any] = {}
    _stub_dependencies(monkeypatch, _graph_with("a", "b"), seen=seen)
    db = _FakeDB([_neighbour(i, 50) for i in range(57)])
    graph = await svc.build_correlation_graph(db, _Run(), limit=10)
    assert graph["coverage"]["same_host_considered"] == 57
    assert graph["coverage"]["not_read"] == 47
    assert len(graph["related"]) == 10


@pytest.mark.asyncio
async def test_a_bounded_read_is_explained_in_the_drawing(monkeypatch):
    """The count alone is not the point: the page has to say it. A graph that
    skipped 47 of 57 neighbours and explained nothing is what this caught."""
    seen: dict[str, Any] = {}
    graph_in = _graph_with("a", "b")
    graph_in["sources"] = {"by_source": [
        {"source": "windows_eventchannel", "alerts": 11, "mapped": True}]}
    _stub_dependencies(monkeypatch, graph_in, seen=seen)
    db = _FakeDB([_neighbour(i, 50) for i in range(57)])
    graph = await svc.build_correlation_graph(db, _Run(), limit=10)
    assert graph["draw_summary"] is not None
    assert any(
        "47 further alerts were not read" in line
        for line in graph["draw_summary"]["also"]
    )


@pytest.mark.asyncio
async def test_the_drawing_is_explained_against_the_population(monkeypatch):
    """`members` is every alert in the window plus the anchor. Passing the
    sample would make "N of N alerts were read" true by construction on exactly
    the graphs that left alerts out."""
    captured: dict[str, Any] = {}

    def _summarise(**kwargs):
        captured.update(kwargs)
        return None

    seen: dict[str, Any] = {}
    _stub_dependencies(monkeypatch, _graph_with("a", "b"), seen=seen)
    monkeypatch.setattr(svc, "summarise", _summarise)
    db = _FakeDB([_neighbour(i, 50) for i in range(57)])
    await svc.build_correlation_graph(db, _Run(), limit=10)
    assert captured["members"] == 58
    assert captured["subject"] == "window"


@pytest.mark.asyncio
async def test_the_pivot_count_excludes_the_alerts_already_drawn(monkeypatch):
    """The badge answers "how many alerts OUTSIDE this picture touched this
    entity". Counting the drawn alerts too would make every node look like a
    pivot."""
    anchor = _Run()
    neighbours = [_neighbour(1, 90)]
    seen: dict[str, Any] = {}
    _stub_dependencies(monkeypatch, _graph_with(str(anchor.id), "b"), seen=seen)
    graph = await svc.build_correlation_graph(_FakeDB(neighbours), anchor)
    assert seen["pivot_excluded"] == [anchor.id, neighbours[0].id]
    host = next(n for n in graph["nodes"] if n["id"] == "host:h")
    assert host["pivot_alerts"] == 56
    process = next(n for n in graph["nodes"] if n["id"] == "process:p")
    assert process["pivot_alerts"] == 0, "absent means none, not unknown"


@pytest.mark.asyncio
async def test_a_host_with_no_recorded_tier_is_unknown_not_normal(monkeypatch):
    """This estate has no asset inventory, so an empty table is an absence of
    opinion rather than a verdict that the machine does not matter."""
    seen: dict[str, Any] = {}
    _stub_dependencies(monkeypatch, _graph_with("a", "b"), seen=seen)
    graph = await svc.build_correlation_graph(_FakeDB([]), _Run())
    host = next(n for n in graph["nodes"] if n["kind"] == "host")
    assert host["criticality"] == {"tier": None, "state": "unknown"}
    assert seen["hosts"] == ["h"]


@pytest.mark.asyncio
async def test_the_anchor_block_names_the_alert_being_drawn(monkeypatch):
    seen: dict[str, Any] = {}
    anchor = _Run()
    _stub_dependencies(monkeypatch, _graph_with(str(anchor.id), "b"), seen=seen)
    graph = await svc.build_correlation_graph(_FakeDB([]), anchor)
    assert graph["anchor"]["run_id"] == str(anchor.id)
    assert graph["anchor"]["host"] == "LABORATORVM002"
    assert graph["anchor"]["at"] == ANCHOR_AT.isoformat()
    assert graph["anchor"]["verdict"] == "benign"


# --- what the log context contributed ----------------------------------------


def test_the_retrieved_events_are_reported_as_part_of_the_graph():
    """The extractor folds the investigation's log events in at materialisation
    time, so a process named by both the alert and its logs is one node. The
    page has to say how many events that was."""
    run = _Run(result_json={"log_context": {
        "log_count": 500, "truncated": True, "status": "collected",
        "window": {"start": "2026-12-31T09:40:17Z", "end": "2026-12-31T10:00:17Z",
                   "host_clock_skewed": False, "host_clock_skew_seconds": 13.6},
    }})
    block = svc._investigation_block(run)
    assert block["events_read"] == 500
    assert block["truncated"] is True
    assert block["window_start"] == "2026-12-31T09:40:17Z"


def test_a_skewed_window_is_carried_onto_the_graph():
    """A graph built on a skewed window is drawing the wrong two hours and
    nothing in the picture would say so. 2.9% of runs skew past the window."""
    run = _Run(result_json={"log_context": {
        "log_count": 0,
        "window": {"host_clock_skewed": True, "host_clock_skew_seconds": 7784.2},
    }})
    block = svc._investigation_block(run)
    assert block["host_clock_skewed"] is True
    assert block["host_clock_skew_seconds"] == 7784.2


def test_a_run_with_no_log_context_reports_absence_not_zero():
    """Nobody looked and found nothing are different states. A `0` here would
    read as a quiet window on a run where the collector never ran."""
    block = svc._investigation_block(_Run(result_json={}))
    assert block["events_read"] is None
    assert block["status"] is None


def test_an_older_run_says_nothing_about_a_skew_it_never_recorded():
    """Rows predating the anchor fix carry no skew field. `False` there would
    assert the clocks agreed, which nobody checked."""
    run = _Run(result_json={"log_context": {"log_count": 12, "window": {}}})
    block = svc._investigation_block(run)
    assert block["host_clock_skewed"] is None
