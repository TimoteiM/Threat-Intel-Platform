"""One alert's correlation graph: what it touched, and who else touched it.

The alert page already shows the alert. What it cannot show is the shape of
the thing the alert is a fragment of — that only exists once two observations
collapse onto one node, which needs more than one alert. So this assembles the
run's own entities together with the entities of the alerts around it on the
same host, and draws the union.

Three distinctions the drawing carries, and none of them is cosmetic:

1. **Corroborated against claimed.** A sensor field is corroborated; a value
   parsed out of free text, or a rule's own opinion, is a claim. Of the ATT&CK
   mappings in this estate a vanishing fraction are ever confirmed, and a
   graph is far more persuasive than a table — so claims are drawn dashed and
   counted separately. Assembly never upgrades a status.
2. **The anchor against its neighbours.** A node the run's own alert witnessed
   is not the same evidence as a node only a neighbouring alert saw. Both are
   drawn; which is which is on every node, and `scope=alert` removes the
   neighbours entirely so a reader can see what this alert alone establishes.
3. **What is not in the picture.** The window, how many alerts were in it, how
   many were read, and why the drawing is the size it is. A graph that quietly
   dropped a third of its nodes reads as a complete picture, which is the one
   thing it must never do.

The heavy lifting is already built and is deliberately not rebuilt here:
`alert_graph_store_service.graph_for_runs` does the indexed read and the
merge, `alert_graph_assembly_service` owns every merge rule, and
`graph_draw_summary_service` writes the size explanation. A second assembler
would be a second set of merge rules, and the two would disagree silently.
"""

from __future__ import annotations

import logging
from datetime import datetime, timedelta, timezone
from typing import Any, Sequence

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.database import AlertBodyInvestigationRun
from app.services.alert_graph_store_service import graph_for_runs, pivots_for
from app.services.asset_criticality_service import criticality_for
from app.services.graph_draw_summary_service import summarise

logger = logging.getLogger(__name__)

#: How far either side of the alert a neighbouring alert counts as related.
#: The page offers 1/6/24/72; this is the default it opens on.
DEFAULT_WINDOW_HOURS = 24
WINDOW_HOURS_CHOICES = (1, 6, 24, 72)
MAX_WINDOW_HOURS = 168

#: How many neighbouring alerts may be read. The budget is spent on the most
#: severe first, so a quiet host draws everything and a noisy one draws the
#: part that matters — and `coverage.not_read` always says what was skipped.
MAX_RELATED = 60

SCOPES = ("all", "alert")


def _aware(value: datetime | None) -> datetime | None:
    if value is None:
        return None
    return value if value.tzinfo else value.replace(tzinfo=timezone.utc)


async def related_runs(
    db: AsyncSession,
    run: AlertBodyInvestigationRun,
    *,
    hours: int = DEFAULT_WINDOW_HOURS,
    limit: int = MAX_RELATED,
) -> tuple[list[AlertBodyInvestigationRun], int]:
    """The alerts around this one on the same host, most severe first.

    Returns `(read, considered)`. Both numbers are reported: `considered` is
    the population and `read` is the sample, and a graph drawn from a sample
    that does not say so is a claim about what was not seen.

    Scoped to the run's own host **and tenant**. The tenant pin is a filter
    rather than a convenience: an unpinned neighbour query on a shared host
    name would draw another customer's alerts onto this customer's page.
    """
    anchor_time = _aware(run.event_time) or _aware(run.created_at)
    host = (run.entity_host or "").strip()
    if not host or anchor_time is None:
        return [], 0

    start = anchor_time - timedelta(hours=hours)
    end = anchor_time + timedelta(hours=hours)
    query = (
        select(AlertBodyInvestigationRun)
        .where(
            AlertBodyInvestigationRun.id != run.id,
            AlertBodyInvestigationRun.entity_host == run.entity_host,
            AlertBodyInvestigationRun.event_time >= start,
            AlertBodyInvestigationRun.event_time <= end,
        )
    )
    if run.tenant_id:
        query = query.where(AlertBodyInvestigationRun.tenant_id == run.tenant_id)
    else:
        # No tenant on the anchor is not "every tenant". A neighbour is only
        # safely this run's neighbour when both sit in the same place.
        query = query.where(AlertBodyInvestigationRun.tenant_id.is_(None))

    found = list((await db.execute(query)).scalars().all())
    considered = len(found)
    found.sort(
        key=lambda r: (
            -(r.source_severity or 0),
            abs(((_aware(r.event_time) or anchor_time) - anchor_time).total_seconds()),
        )
    )
    return found[:limit], considered


def _related_row(row: AlertBodyInvestigationRun, *, read: bool) -> dict[str, Any]:
    return {
        "run_id": str(row.id),
        "rule_id": row.detection_rule_id,
        "detection": row.detection_name or row.title,
        "at": (_aware(row.event_time).isoformat() if row.event_time else None),
        "severity": row.source_severity,
        "verdict": row.overall_verdict,
        "read": read,
    }


def _mark_origin(graph: dict[str, Any], anchor_id: str) -> None:
    """Say, on every node and edge, whether the run's own alert saw it.

    Without this the graph answers "what is on this host" when the page asked
    "what did this alert touch". Both are useful; conflating them lets a
    neighbour's finding read as this alert's.
    """
    for node in graph.get("nodes") or []:
        witnesses = node.get("witnesses") or []
        node["anchor"] = any(str(w.get("run_id")) == anchor_id for w in witnesses)
        for witness in witnesses:
            witness["anchor"] = str(witness.get("run_id")) == anchor_id
    edge_anchor = {
        n["id"] for n in (graph.get("nodes") or []) if n.get("anchor")
    }
    for edge in graph.get("edges") or []:
        # An edge is the anchor's when both its ends are: an edge from a node
        # this alert saw to one it did not is the neighbour's statement.
        edge["anchor"] = edge.get("source") in edge_anchor and edge.get("target") in edge_anchor


async def _annotate_hosts(db: AsyncSession, graph: dict[str, Any]) -> None:
    """Which machines matter, as a person recorded it.

    Absent means unknown, never "not a crown jewel": this estate has no asset
    inventory, so an empty table is an absence of opinion and the node says
    `unknown` rather than showing nothing.
    """
    hosts = [n["label"] for n in (graph.get("nodes") or []) if n.get("kind") == "host"]
    if not hosts:
        return
    tiers = await criticality_for(db, hosts)
    for node in graph["nodes"]:
        if node.get("kind") != "host":
            continue
        node["criticality"] = tiers.get(node["label"]) or {
            "tier": None,
            "state": "unknown",
        }


async def _annotate_pivots(
    db: AsyncSession, graph: dict[str, Any], run_ids: Sequence[Any]
) -> None:
    """How many alerts outside this window touched each entity.

    This is the number that turns a graph into a lead: an address seen by one
    alert is an observation, the same address seen by two hundred is either
    infrastructure or the estate's own. One indexed select on `merge_key`.
    """
    nodes = graph.get("nodes") or []
    if not nodes:
        return
    elsewhere = await pivots_for(db, [n["id"] for n in nodes], exclude_runs=run_ids)
    for node in nodes:
        node["pivot_alerts"] = elsewhere.get(node["id"], 0)


def _investigation_block(run: AlertBodyInvestigationRun) -> dict[str, Any]:
    """How many retrieved SIEM events were read into the graph.

    Read from the stored log context rather than recounted: the extractor
    already folded these events in at materialisation time, through the same
    builder as the alert body, which is why a process named by both the alert
    and its log context is one node and not two.
    """
    context = ((run.result_json or {}).get("log_context")) or {}
    count = context.get("log_count")
    window = context.get("window") or {}
    return {
        "events_read": int(count) if isinstance(count, int) else None,
        "truncated": bool(context.get("truncated")),
        "status": context.get("status"),
        # The window those events came from, and whether the host's clock
        # agreed with it — a graph built on a skewed window is drawing the
        # wrong two hours and nothing in the picture would say so.
        "window_start": window.get("start"),
        "window_end": window.get("end"),
        "host_clock_skewed": window.get("host_clock_skewed"),
        "host_clock_skew_seconds": window.get("host_clock_skew_seconds"),
    }


async def build_correlation_graph(
    db: AsyncSession,
    run: AlertBodyInvestigationRun,
    *,
    hours: int = DEFAULT_WINDOW_HOURS,
    scope: str = "all",
    limit: int = MAX_RELATED,
) -> dict[str, Any]:
    """The run's correlation graph, with what it is not stated beside it."""
    if scope not in SCOPES:
        # Not defaulted: `scope=alert` is the narrower picture, and silently
        # widening it would answer a question nobody asked.
        raise ValueError(f"unknown scope {scope!r}; expected one of {SCOPES}")

    anchor_id = str(run.id)
    neighbours: list[AlertBodyInvestigationRun] = []
    considered = 0
    if scope == "all":
        neighbours, considered = await related_runs(db, run, hours=hours, limit=limit)

    run_ids = [run.id] + [r.id for r in neighbours]
    graph = await graph_for_runs(db, run_ids)
    _mark_origin(graph, anchor_id)
    await _annotate_hosts(db, graph)
    await _annotate_pivots(db, graph, run_ids)

    read_ids = {str(r.id) for r in neighbours}
    graph["anchor"] = {
        "run_id": anchor_id,
        "host": run.entity_host,
        "account": run.entity_user,
        "detection": run.detection_name or run.title,
        "rule_id": run.detection_rule_id,
        "at": (_aware(run.event_time).isoformat() if run.event_time else None),
        "severity": run.source_severity,
        "verdict": run.overall_verdict,
    }
    graph["scope"] = scope
    graph["window_hours"] = hours

    # Extended, not replaced. `graph_for_runs` has already written
    # `alerts_read`, `alerts_dropped` and `entity_rows_read` here, and
    # `graph_draw_summary_service.summarise` reads `alerts_dropped` to say the
    # drawing is incomplete. Overwriting the dict would silence that sentence
    # on exactly the graphs that need it.
    #
    # The two budgets are separate and both are reported: `not_read` is the
    # neighbours this service never passed in, `alerts_dropped` the ones the
    # store dropped from what it was given.
    coverage = dict(graph.get("coverage") or {})
    coverage.update(
        {
            "window_hours": hours,
            "same_host_considered": considered,
            "not_read": max(0, considered - len(neighbours)),
            "selected_by": "the alert's own source severity, then nearness in time",
            "scope_note": (
                "Only this alert's own observations are drawn."
                if scope == "alert"
                else None
            ),
        }
    )
    graph["coverage"] = coverage
    graph["related"] = [_related_row(r, read=str(r.id) in read_ids) for r in neighbours]
    graph["investigation"] = _investigation_block(run)
    # `members` is the population, not the sample: every alert in the window
    # plus the anchor itself. Passing the sample would make "N of N alerts were
    # read" true by construction on exactly the graphs that left alerts out.
    graph["draw_summary"] = summarise(
        graph=graph,
        members=considered + 1,
        distinct_rules=len(
            {r.detection_rule_id for r in neighbours if r.detection_rule_id}
            | ({run.detection_rule_id} if run.detection_rule_id else set())
        )
        or None,
        subject="window",
    )
    return graph
