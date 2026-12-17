"""The OpenSearch client: failover, paging, and never printing the password.

No cluster. httpx is replaced at the transport level so the failure modes that
matter — a node refusing connections, a node returning 500, a wrong password —
are exercised as they actually arrive rather than as mocks of what they might be.
"""

from __future__ import annotations

import httpx
import pytest

from app.services import opensearch_client as osc


NODES = ("https://os-1:9200", "https://os-2:9200", "https://os-3:9200")


class Settings:
    opensearch_node1, opensearch_node2, opensearch_node3 = NODES
    opensearch_username = "admin"
    opensearch_password = "hunter2-the-real-one"
    opensearch_verify_tls = False
    opensearch_ca_bundle = ""
    opensearch_connect_timeout_seconds = 1
    opensearch_request_timeout_seconds = 2


@pytest.fixture(autouse=True)
def _clean_health():
    osc.reset_node_health()
    yield
    osc.reset_node_health()


def _client(handler, settings=None):
    client = osc.OpenSearchClient(settings=settings or Settings())
    client._client = httpx.Client(
        transport=httpx.MockTransport(handler),
        auth=(client._username, client._password),
    )
    return client


# --- credentials -------------------------------------------------------------

def test_the_password_is_unwrapped_from_a_secret():
    """pydantic renders a SecretStr as `**********`, which reaches the cluster
    as a wrong password and comes back 401 — a bug that looks like a
    misconfiguration rather than like a bug."""
    from pydantic import SecretStr

    class Secret(Settings):
        opensearch_password = SecretStr("hunter2-the-real-one")

    client = osc.OpenSearchClient(settings=Secret())
    try:
        assert client._password == "hunter2-the-real-one"
    finally:
        client.close()


def test_redaction_removes_the_password_from_anything_logged():
    text = "GET https://admin:hunter2-the-real-one@os-1:9200/ failed; Authorization: Basic abc123"
    out = osc.redact(text, username="admin", password="hunter2-the-real-one")
    assert "hunter2-the-real-one" not in out
    assert "abc123" not in out
    assert "***" in out


def test_a_connection_error_never_carries_the_password_into_the_log(caplog):
    """httpx puts the URL in its exception text, and a URL can carry basic auth."""
    def handler(request):
        raise httpx.ConnectError(
            "failed connecting to https://admin:hunter2-the-real-one@os-1:9200"
        )

    client = _client(handler)
    with caplog.at_level("INFO"):
        with pytest.raises(osc.OpenSearchUnavailable) as caught:
            client.ping()
    client.close()

    assert "hunter2-the-real-one" not in caplog.text
    assert "hunter2-the-real-one" not in str(caught.value)


# --- failover ----------------------------------------------------------------

def test_a_dead_node_is_skipped_and_another_answers():
    """An unavailable node is not an unavailable cluster, and alert processing
    must not stop because one box is down."""
    seen: list[str] = []

    def handler(request):
        seen.append(request.url.host)
        if request.url.host == "os-1":
            raise httpx.ConnectError("refused")
        return httpx.Response(200, json={"cluster_name": "C00", "version": {"number": "2.19.4"}})

    # Only two nodes, so the rotation cannot accidentally avoid os-1.
    class TwoNodes(Settings):
        opensearch_node1, opensearch_node2, opensearch_node3 = ("https://os-1:9200", "https://os-2:9200", "")

    client = _client(handler, TwoNodes())
    for _ in range(6):
        osc.reset_node_health()
        client.ping()
    client.close()
    assert "os-2" in seen


def test_every_node_failing_is_reported_not_swallowed():
    def handler(request):
        raise httpx.ConnectError("refused")

    client = _client(handler)
    with pytest.raises(osc.OpenSearchUnavailable):
        client.ping()
    client.close()


def test_a_five_hundred_moves_to_the_next_node():
    def handler(request):
        if request.url.host == "os-1":
            return httpx.Response(503, text="node overloaded")
        return httpx.Response(200, json={"cluster_name": "C00", "version": {"number": "2.19.4"}})

    class TwoNodes(Settings):
        opensearch_node1, opensearch_node2, opensearch_node3 = ("https://os-1:9200", "https://os-2:9200", "")

    client = _client(handler, TwoNodes())
    assert client.ping()["cluster"] == "C00"
    client.close()


def test_a_rejected_password_is_not_retried_against_every_node():
    """Three nodes times a wrong password is how an account gets locked out."""
    attempts: list[str] = []

    def handler(request):
        attempts.append(str(request.url))
        return httpx.Response(401, json={"error": "unauthorised"})

    client = _client(handler)
    with pytest.raises(osc.OpenSearchError, match="rejected the credentials"):
        client.ping()
    client.close()
    assert len(attempts) == 1


def test_a_failed_node_is_put_in_cooldown(monkeypatch):
    # The rotation is random on purpose, so concurrent alerts do not all land on
    # node 1. Pinned here, or this test passes or fails on a coin toss.
    monkeypatch.setattr(osc.random, "randrange", lambda _n: 0)

    def handler(request):
        if request.url.host == "os-1":
            raise httpx.ConnectError("refused")
        return httpx.Response(200, json={"cluster_name": "C00", "version": {}})

    class TwoNodes(Settings):
        opensearch_node1, opensearch_node2, opensearch_node3 = ("https://os-1:9200", "https://os-2:9200", "")

    client = _client(handler, TwoNodes())
    client.ping()
    assert not osc._node_is_cool("https://os-1:9200")
    assert osc._node_is_cool("https://os-2:9200")
    client.close()


# --- paging and bounds -------------------------------------------------------

def _paging_handler(total: int, page_size: int):
    def handler(request):
        body = request.read().decode() or "{}"
        import json as _json

        parsed = _json.loads(body)
        after = parsed.get("search_after")
        start = int(after[0]) if after else 0
        size = int(parsed.get("size") or page_size)
        hits = [
            {"_index": "wazuh-alerts-4.x-2026.09.23", "_id": f"doc{i}",
             "_source": {"timestamp": f"t{i}"}, "sort": [i + 1, f"doc{i}"]}
            for i in range(start, min(start + size, total))
        ]
        return httpx.Response(200, json={"hits": {"hits": hits}})

    return handler


def test_paging_walks_the_whole_result_with_search_after():
    client = _client(_paging_handler(total=250, page_size=100))
    result = client.search_all(
        indices=["wazuh-alerts-4.x-2026.09.23"], query={"match_all": {}},
        sort=[{"timestamp": "asc"}, {"_id": "asc"}], page_size=100, max_hits=500,
    )
    client.close()
    assert len(result.hits) == 250
    assert result.pages == 3
    assert result.truncated is False


def test_the_cap_is_enforced_and_declared():
    """23 million documents a day means an uncapped read is how a report takes
    the search cluster down. Hitting the cap is reported, not hidden."""
    client = _client(_paging_handler(total=5000, page_size=100))
    result = client.search_all(
        indices=["i"], query={"match_all": {}},
        sort=[{"timestamp": "asc"}, {"_id": "asc"}], page_size=100, max_hits=250,
    )
    client.close()
    assert len(result.hits) == 250
    assert result.truncated is True


def test_a_repeated_document_is_not_returned_twice():
    """A cluster mid-refresh can hand back an overlapping page."""
    pages = iter([
        [{"_index": "i", "_id": "a", "_source": {}, "sort": [1, "a"]},
         {"_index": "i", "_id": "b", "_source": {}, "sort": [2, "b"]}],
        [{"_index": "i", "_id": "b", "_source": {}, "sort": [2, "b"]},
         {"_index": "i", "_id": "c", "_source": {}, "sort": [3, "c"]}],
        [],
    ])

    def handler(request):
        return httpx.Response(200, json={"hits": {"hits": next(pages, [])}})

    client = _client(handler)
    result = client.search_all(
        indices=["i"], query={"match_all": {}},
        sort=[{"timestamp": "asc"}, {"_id": "asc"}], page_size=2, max_hits=50,
        use_pit=False,   # the overlap this covers is the one a PIT prevents
    )
    client.close()
    assert [h["_id"] for h in result.hits] == ["a", "b", "c"]


def test_no_nodes_or_no_credentials_is_a_configuration_error():
    class NoNodes(Settings):
        opensearch_node1 = opensearch_node2 = opensearch_node3 = ""

    with pytest.raises(osc.OpenSearchNotConfigured):
        osc.OpenSearchClient(settings=NoNodes())

    class NoAuth(Settings):
        opensearch_password = ""

    with pytest.raises(osc.OpenSearchNotConfigured):
        osc.OpenSearchClient(settings=NoAuth())


def test_a_missing_ca_bundle_says_so(tmp_path):
    """Otherwise httpx raises a bare FileNotFoundError and a reachable,
    correctly configured cluster is reported as 'not configured'."""
    class WithCa(Settings):
        opensearch_verify_tls = True
        opensearch_ca_bundle = str(tmp_path / "nope.crt")

    with pytest.raises(osc.OpenSearchNotConfigured, match="CA bundle"):
        osc.OpenSearchClient(settings=WithCa())


# --- consistent pagination ---------------------------------------------------

def test_paging_uses_a_point_in_time_so_pages_compose():
    """This cluster indexes about 274 documents a second. A refresh between page
    2 and page 3 shifts everything after the cursor, so pages walked over a live
    index do not add up to one answer."""
    calls: list[dict] = []

    def handler(request):
        import json as _json

        if request.method == "DELETE":
            calls.append({"deleted": True})
            return httpx.Response(200, json={"succeeded": True})
        if request.url.path.endswith("/_search/point_in_time"):
            return httpx.Response(200, json={"pit_id": "PIT-1"})
        body = _json.loads(request.read().decode() or "{}")
        calls.append(body)
        after = body.get("search_after")
        start = int(after[0]) if after else 0
        hits = [
            {"_index": "i", "_id": f"d{i}", "_source": {}, "sort": [i + 1, f"d{i}"]}
            for i in range(start, min(start + body["size"], 3))
        ]
        return httpx.Response(200, json={"hits": {"hits": hits}, "pit_id": "PIT-2"})

    client = _client(handler)
    result = client.search_all(
        indices=["i"], query={"match_all": {}},
        sort=[{"timestamp": "asc"}, {"_id": "asc"}], page_size=2, max_hits=50,
    )
    client.close()

    searches = [c for c in calls if "size" in c]
    assert result.consistent is True
    assert searches[0]["pit"]["id"] == "PIT-1"
    # The cluster may rotate the id on every response; the next page must use
    # the new one or it pages a PIT that no longer exists.
    assert searches[1]["pit"]["id"] == "PIT-2"
    assert any(c.get("deleted") for c in calls), "a leaked PIT pins segments on the cluster"


def test_a_cluster_that_will_not_open_a_pit_is_still_queried():
    """Consistency is an improvement, not a precondition for reading logs."""
    def handler(request):
        if request.url.path.endswith("/_search/point_in_time"):
            return httpx.Response(400, text="point in time not supported")
        return httpx.Response(200, json={"hits": {"hits": [
            {"_index": "i", "_id": "a", "_source": {}, "sort": [1, "a"]}]}})

    client = _client(handler)
    result = client.search_all(
        indices=["i"], query={"match_all": {}},
        sort=[{"timestamp": "asc"}, {"_id": "asc"}], page_size=10, max_hits=10,
    )
    client.close()
    assert result.consistent is False
    assert len(result.hits) == 1


# --- coverage: matched, returned, complete -----------------------------------
#
# Backlog 55's blocker: `search_all` reported no total, so every prevalence
# answer it could give was a floor presented as a number.

def test_without_track_total_the_match_count_is_absent_not_zero():
    """The dangerous direction. A caller that did not ask for a total must not
    be able to read one, and must not read "nothing asked" as "nothing matched".

    This is the default path, so it is the one every existing caller is on.
    """
    from app.services.absence import CHECK_FAILED, is_absent, reason_of

    def handler(request):
        if request.url.path.endswith("/_search/point_in_time"):
            return httpx.Response(400, text="no pit")
        body = request.read().decode()
        assert '"track_total_hits":false' in body.replace(" ", ""), (
            "the default must still not ask the cluster to count"
        )
        return httpx.Response(200, json={"hits": {"hits": [
            {"_index": "i", "_id": "a", "_source": {}, "sort": [1, "a"]}]}})

    client = _client(handler)
    result = client.search_all(
        indices=["i"], query={"match_all": {}},
        sort=[{"timestamp": "asc"}, {"_id": "asc"}], page_size=10, max_hits=10,
    )
    client.close()

    coverage = result.coverage
    assert coverage.matched is None
    assert coverage.returned == 1
    assert coverage.complete is False, (
        "one hit and no total is not a complete read; it is an unmeasured one"
    )
    value = coverage.matched_value()
    assert is_absent(value), "an uncounted total must not come back as a number"
    assert reason_of(value) and CHECK_FAILED in str(value.kind)
    assert "not zero" in coverage.describe() or "not counted" in coverage.describe()


def test_track_total_reports_an_exact_count_and_calls_the_read_complete():
    """The positive control for the test above: with a total asked for and the
    whole population returned, `complete` must actually be True — otherwise the
    refusal above would pass while the feature does nothing."""
    def handler(request):
        if request.url.path.endswith("/_search/point_in_time"):
            return httpx.Response(400, text="no pit")
        return httpx.Response(200, json={"hits": {
            "total": {"value": 2, "relation": "eq"},
            "hits": [
                {"_index": "i", "_id": "a", "_source": {}, "sort": [1, "a"]},
                {"_index": "i", "_id": "b", "_source": {}, "sort": [2, "b"]},
            ],
        }})

    client = _client(handler)
    result = client.search_all(
        indices=["i"], query={"match_all": {}},
        sort=[{"timestamp": "asc"}, {"_id": "asc"}], page_size=10, max_hits=10,
        track_total=True,
    )
    client.close()

    coverage = result.coverage
    assert coverage.matched == 2
    assert coverage.returned == 2
    assert coverage.complete is True
    assert coverage.matched_value() == 2


def test_a_capped_total_is_a_floor_and_never_an_int():
    """OpenSearch stops counting at the limit and says so with `relation: gte`.
    "at least 10,000" read as "10,000" is the defect this whole type exists for.
    """
    from app.services.absence import LOWER_BOUND, is_absent

    def handler(request):
        if request.url.path.endswith("/_search/point_in_time"):
            return httpx.Response(400, text="no pit")
        return httpx.Response(200, json={"hits": {
            "total": {"value": 10000, "relation": "gte"},
            "hits": [{"_index": "i", "_id": "a", "_source": {}, "sort": [1, "a"]}],
        }})

    client = _client(handler)
    result = client.search_all(
        indices=["i"], query={"match_all": {}},
        sort=[{"timestamp": "asc"}, {"_id": "asc"}], page_size=1, max_hits=1,
        track_total=10000,
    )
    client.close()

    coverage = result.coverage
    assert coverage.matched == 10000
    assert coverage.relation == "gte"
    assert coverage.complete is False
    value = coverage.matched_value()
    assert is_absent(value) and value.kind == LOWER_BOUND
    # `absent()` stringifies `raw` by design, so the floor travels as text.
    assert value.raw == "10000", "the floor travels, so the reader has the number"
    assert "at least" in coverage.describe()


def test_count_asks_the_count_api_and_returns_an_exact_coverage():
    """The prevalence primitive. It must hit `_count` — not `_search` with a
    size of 0 — because the point is to not read documents at all."""
    paths: list[str] = []

    def handler(request):
        paths.append(request.url.path)
        return httpx.Response(200, json={
            "count": 207,
            "_shards": {"total": 120, "successful": 120, "skipped": 0, "failed": 0},
        })

    client = _client(handler)
    coverage = client.count(indices=["wazuh-alerts-4.x-2026.10.22"],
                            query={"term": {"data.win.eventdata.serviceName": "x"}})
    client.close()

    assert any(p.endswith("/_count") for p in paths), paths
    assert coverage.matched == 207
    assert coverage.relation == "eq"
    assert coverage.matched_value() == 207


def test_a_count_with_a_failed_shard_is_a_floor():
    """A partial count is smaller than the truth, and before this it would have
    read as a smaller population. Named, not counted."""
    from app.services.absence import LOWER_BOUND, is_absent

    def handler(request):
        return httpx.Response(200, json={
            "count": 150,
            "_shards": {"total": 120, "successful": 118, "skipped": 0, "failed": 2},
        })

    client = _client(handler)
    coverage = client.count(indices=["i"], query={"match_all": {}})
    client.close()

    assert coverage.matched == 150
    assert coverage.relation == "gte"
    value = coverage.matched_value()
    assert is_absent(value) and value.kind == LOWER_BOUND


def test_distinct_values_over_no_indices_asks_nothing_and_measures_nothing():
    """`asked` is False, so `count_value()` is an absence. The prevalence
    helper cannot reach this — it resolves indices first — so it is tested
    where it lives."""
    from app.services.absence import is_absent

    def handler(request):  # pragma: no cover - must not be called
        raise AssertionError("no request should be made when there is no index")

    client = _client(handler)
    result = client.distinct_values(indices=[], query={"match_all": {}},
                                   field="agent.name")
    client.close()
    assert result.asked is False
    assert result.names == ()
    assert is_absent(result.count_value())


def test_distinct_values_keeps_the_order_the_cluster_gave():
    """Most documents first is the cluster's own ordering, and it is the one an
    analyst wants: the busiest host is the one to look at."""
    def handler(request):
        return httpx.Response(200, json={
            "hits": {"hits": []},
            "_shards": {"total": 1, "successful": 1, "skipped": 0, "failed": 0},
            "aggregations": {"values": {
                "buckets": [
                    {"key": "BUSY", "doc_count": 900},
                    {"key": "QUIET", "doc_count": 2},
                ],
                "sum_other_doc_count": 0,
            }},
        })

    client = _client(handler)
    result = client.distinct_values(indices=["i"], query={"match_all": {}},
                                    field="agent.name")
    client.close()
    assert result.names == ("BUSY", "QUIET")
    assert result.values[0] == ("BUSY", 900)
    assert result.count_value() == 2


def test_counting_nowhere_is_not_counting_zero():
    """No indices means there was nowhere to ask. The absence convention's
    oldest trap, one layer down."""
    def handler(request):  # pragma: no cover - must not be called
        raise AssertionError("no request should be made when there is no index")

    client = _client(handler)
    coverage = client.count(indices=[], query={"match_all": {}})
    client.close()
    assert coverage.matched is None
