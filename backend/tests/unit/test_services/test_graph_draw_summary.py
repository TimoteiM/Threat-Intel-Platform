"""Why a graph is as small as it is.

Node count tracks distinct behaviour, not alert volume, and the estate makes
that plain: 8 alerts over 8 rules draw 33 nodes, while 1,889 alerts over 1
rule draw 2. Both are correct and neither said so.
"""

from __future__ import annotations

from app.services.graph_draw_summary_service import summarise


def _graph(nodes: int, *, read=None, dropped=0, sources=None, collapsed=None):
    return {
        "nodes": [{"id": f"n{i}"} for i in range(nodes)],
        "coverage": {"alerts_read": read, "alerts_dropped": dropped},
        "sources": {"by_source": sources or []},
        "collapsed": collapsed or [],
    }


def test_a_case_whose_source_cannot_be_read_says_so_first():
    """#1849: 1,889 alerts, every one from `appsec-agent`, which has no field
    map. Two nodes is everything that could be read, and that is not a finding
    that little happened."""
    summary = summarise(
        graph=_graph(2, read=300, dropped=1589,
                     sources=[{"source": "appsec-agent", "alerts": 300, "mapped": False}]),
        members=1889, distinct_rules=1,
    )
    assert summary is not None
    assert summary["severity"] == "primary"
    assert "no field map" in summary["headline"]
    assert "not a finding that little happened" in summary["headline"]


def test_many_alerts_describing_few_things_is_explained_as_repetition():
    """#71: 1,217 alerts, 1,488 extracted observations, 22 distinct things.
    The analyst's cue is tuning, not hunting."""
    summary = summarise(
        graph=_graph(22, read=300, dropped=917,
                     sources=[{"source": "windows_eventchannel", "alerts": 300, "mapped": True}]),
        members=1217, distinct_rules=14,
    )
    assert summary is not None
    assert summary["severity"] == "note"
    assert "describe 22 distinct things" in summary["headline"]
    assert "not how often it was reported" in summary["headline"]
    assert any("not read" in note for note in summary["also"])


def test_a_proportionate_graph_says_nothing():
    """#1440: 8 alerts, 33 nodes. The common answer must stay quiet or the
    explanations that matter go unread."""
    assert summarise(
        graph=_graph(33, read=8, sources=[
            {"source": "windows_eventchannel", "alerts": 8, "mapped": True}]),
        members=8, distinct_rules=8,
    ) is None


def test_a_partly_unreadable_case_is_a_footnote_not_the_headline():
    """A case of mostly-Windows alerts with a few from an unmapped source draws
    most of itself; saying "almost nothing could be examined" would be false."""
    summary = summarise(
        graph=_graph(40, read=100, sources=[
            {"source": "windows_eventchannel", "alerts": 88, "mapped": True},
            {"source": "unstructured syslog", "alerts": 12, "mapped": False},
        ]),
        members=100, distinct_rules=9,
    )
    assert summary is not None
    assert summary["severity"] == "note"
    assert summary["headline"] is None
    assert any("no field map" in note for note in summary["also"])


def test_a_bounded_read_is_always_stated():
    """It is the one reason the drawing is incomplete rather than compact."""
    summary = summarise(
        graph=_graph(56, read=300, dropped=261, sources=[
            {"source": "windows_eventchannel", "alerts": 300, "mapped": True}]),
        members=561, distinct_rules=14,
    )
    assert summary is not None
    assert any("261 further alerts were not read" in n for n in summary["also"])


def test_folding_is_reported_as_its_own_reason():
    summary = summarise(
        graph=_graph(17, read=12, sources=[
            {"source": "windows_eventchannel", "alerts": 12, "mapped": True}],
            collapsed=[{"kind": "account", "members": 191}]),
        members=12, distinct_rules=4,
    )
    assert summary is not None
    assert any("191 near-identical nodes were folded" in n for n in summary["also"])


# --- the two reporting defects found by instrumenting case #71 -------------

def test_the_node_count_is_attributed_to_the_alerts_actually_read():
    """Case #71 holds 1,217 alerts, the graph reads 300, and draws 22 nodes.

    The first version said "1,217 alerts describe 22 distinct things" — a node
    count from one population stated against another. That is the wrong-source
    mistake this project keeps paying for, in user-facing text.
    """
    graph = {
        "nodes": [{"kind": "process"} for _ in range(22)],
        "coverage": {"alerts_read": 300, "alerts_dropped": 917},
        "sources": {"by_source": [
            {"source": "windows_eventchannel", "alerts": 300, "mapped": True}
        ]},
    }
    out = summarise(graph=graph, members=1217, distinct_rules=14)
    assert out is not None
    assert "300 of this case's 1217 alerts" in out["headline"]
    assert "1217 alerts across 14 distinct rules describe" not in out["headline"]
    assert out["severity"] == "note"


def test_a_fully_read_case_still_reads_naturally():
    graph = {
        "nodes": [{"kind": "process"} for _ in range(6)],
        "coverage": {"alerts_read": 60, "alerts_dropped": 0},
        "sources": {"by_source": [
            {"source": "windows_eventchannel", "alerts": 60, "mapped": True}
        ]},
    }
    out = summarise(graph=graph, members=60, distinct_rules=3)
    assert out is not None
    assert out["headline"].startswith("60 alerts across 3 distinct rules describe 6")


def test_a_collapse_group_reports_what_it_stands_for_not_only_its_nodes():
    """On #71 the 6 folded process nodes had absorbed 176 further merge keys,
    so "7 nodes" understated that group's evidence by about 25 times."""
    graph = {
        "nodes": [{"kind": "process"} for _ in range(22)],
        "coverage": {"alerts_read": 300, "alerts_dropped": 0},
        "sources": {"by_source": [
            {"source": "windows_eventchannel", "alerts": 300, "mapped": True}
        ]},
        "collapsed": [{"id": "g", "members": 7, "observations": 183}],
    }
    out = summarise(graph=graph, members=300, distinct_rules=14)
    assert out is not None
    folded_line = next(r for r in out["also"] if "folded" in r)
    assert "standing for 183 observations" in folded_line


def test_a_group_that_absorbed_nothing_does_not_claim_it_did():
    graph = {
        "nodes": [{"kind": "account"} for _ in range(10)],
        "coverage": {"alerts_read": 200, "alerts_dropped": 0},
        "sources": {"by_source": [
            {"source": "windows_eventchannel", "alerts": 200, "mapped": True}
        ]},
        "collapsed": [{"id": "g", "members": 9, "observations": 9}],
    }
    out = summarise(graph=graph, members=200, distinct_rules=4)
    assert out is not None
    folded_line = next(r for r in out["also"] if "folded" in r)
    assert "standing for" not in folded_line


def test_a_selection_budget_counts_as_a_bounded_read():
    """Two budgets leave alerts out and a reader cannot act on the difference.

    `alerts_dropped` is what the store dropped from the ids it was handed;
    `not_read` is what the caller's own selection never handed over. The
    correlation graph's neighbour budget lives in the second, and while only
    the first was read a graph that had skipped 47 of 57 neighbours explained
    nothing at all.
    """
    graph = _graph(20, read=11, sources=[
        {"source": "windows_eventchannel", "alerts": 11, "mapped": True}])
    graph["coverage"]["not_read"] = 47
    summary = summarise(graph=graph, members=58)
    assert summary is not None
    assert any("47 further alerts were not read" in n for n in summary["also"])


def test_both_budgets_are_added_rather_than_one_hiding_the_other():
    graph = _graph(20, read=11, dropped=3, sources=[
        {"source": "windows_eventchannel", "alerts": 11, "mapped": True}])
    graph["coverage"]["not_read"] = 47
    summary = summarise(graph=graph, members=61)
    assert summary is not None
    assert any("50 further alerts were not read" in n for n in summary["also"])


def test_the_subject_names_what_the_alerts_were_gathered_by():
    """The same three explanations hold for a case and for one alert's
    correlation window, and the sentence has to say which it is: a reader told
    "almost nothing in this case could be examined" on an alert page would go
    looking for a case."""
    graph = _graph(2, read=300, sources=[
        {"source": "appsec-agent", "alerts": 300, "mapped": False}])
    case = summarise(graph=graph, members=1889)
    window = summarise(graph=graph, members=1889, subject="window")
    assert case is not None and window is not None
    assert "in this case could be examined" in case["headline"]
    assert "in this window could be examined" in window["headline"]


def test_the_repetition_sentence_takes_the_subject_too():
    graph = _graph(10, read=80, sources=[
        {"source": "windows_eventchannel", "alerts": 80, "mapped": True}])
    out = summarise(graph=graph, members=500, subject="window")
    assert out is not None
    assert "of this window's 500 alerts" in out["headline"]
