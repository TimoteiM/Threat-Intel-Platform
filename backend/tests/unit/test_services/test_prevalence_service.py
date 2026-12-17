r"""Estate-wide prevalence: the pin, the floor, and the manager.

Backlog 55 step 2. No cluster — httpx is replaced at the transport level, the
same way `test_opensearch_client` does it, so what is asserted is the bytes
that would reach the cluster rather than a mock of the call.

The two assertions this file exists for:

* **the pin reaches the wire**, with the complement that a tenant without one
  is refused — a refusal test on its own proves nothing, because six refusal
  tests once passed while the thing underneath denied everything;
* **a truncated host list is never a host count.** That is the whole of
  backlog 55: "at least 10" presented as "10 hosts".
"""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

import httpx
import pytest

from app.services import opensearch_client as osc
from app.services import prevalence_service as ps
from app.services.absence import LOWER_BOUND, is_absent
from app.services.opensearch_tenants import TenantIntegration

START = datetime(2026, 10, 22, 0, 0, tzinfo=timezone.utc)
END = START + timedelta(days=1)
PIN_FIELD = "manager.name"
PIN_VALUE = "wm-c00.siembiot.int"


@pytest.fixture(autouse=True)
def _clean_health():
    osc.reset_node_health()
    yield
    osc.reset_node_health()


def _integration(**overrides) -> TenantIntegration:
    base = dict(
        tenant_id="c00",
        opensearch_node1="https://os-1:9200",
        opensearch_username="admin",
        opensearch_password="hunter2",
        opensearch_verify_tls=False,
        opensearch_index_pattern="wazuh-alerts-4.x-*",
        opensearch_tenant_field=PIN_FIELD,
        opensearch_tenant_value_list=[PIN_VALUE],
    )
    base.update(overrides)
    return TenantIntegration(**base)


class _Cluster:
    """A cluster that records every body it was sent."""

    def __init__(self, *, count=12, hosts=(("H1", 7), ("H2", 5)),
                 other_docs=0, forwarded=0, shards_failed=0, agg=True):
        self.bodies: list[dict] = []
        self.paths: list[str] = []
        self._count = count
        self._hosts = hosts
        self._other = other_docs
        self._forwarded = forwarded
        self._shards_failed = shards_failed
        self._agg = agg

    def __call__(self, request):
        self.paths.append(request.url.path)
        if request.url.path.startswith("/_cat/indices"):
            return httpx.Response(200, json=[{"index": "wazuh-alerts-4.x-2026.10.22"}])
        body = json.loads(request.read().decode() or "{}")
        self.bodies.append(body)
        if request.url.path.endswith("/_count"):
            # The forwarded-only count is the one whose filter names agent.id.
            text = json.dumps(body)
            value = self._forwarded if f'"{ps.MANAGER_AGENT_ID}"' in text else self._count
            return httpx.Response(200, json={
                "count": value,
                "_shards": {"total": 1, "successful": 1, "skipped": 0, "failed": 0},
            })
        payload = {
            "hits": {"hits": []},
            "_shards": {"total": 1, "successful": 1, "skipped": 0,
                        "failed": self._shards_failed},
        }
        if self._agg:
            payload["aggregations"] = {"values": {
                "buckets": [{"key": k, "doc_count": n} for k, n in self._hosts],
                "sum_other_doc_count": self._other,
            }}
        return httpx.Response(200, json=payload)


def _client(handler):
    client = osc.OpenSearchClient(settings=_integration())
    client._client = httpx.Client(
        transport=httpx.MockTransport(handler),
        auth=(client._username, client._password),
    )
    return client


def _run(cluster, integration=None, **kwargs):
    client = _client(cluster)
    try:
        return ps.host_prevalence(
            integration or _integration(),
            field=kwargs.pop("field", "data.win.eventdata.serviceName"),
            value=kwargs.pop("value", "BadService"),
            start=START, end=END, client=client, **kwargs,
        )
    finally:
        client.close()


# --- the pin -----------------------------------------------------------------

def test_every_query_carries_the_tenant_pin_as_a_filter():
    """The positive control, and the one that matters: with a configured
    tenant the question is actually asked, and **every** body sent carries the
    pin in `filter` — not `should`, where another clause matching could return
    a different customer's documents.

    Checked on every body rather than the first: three calls go out, and a pin
    missing from the third is a pin missing.
    """
    cluster = _Cluster()
    result = _run(cluster)

    assert result.answered, result.refusal
    assert cluster.bodies, "no query was sent at all"
    for body in cluster.bodies:
        filters = body["query"]["bool"]["filter"]
        pins = [f for f in filters if "terms" in f and PIN_FIELD in f["terms"]]
        assert pins == [{"terms": {PIN_FIELD: [PIN_VALUE]}}], (
            f"a body reached the cluster without the tenant pin in its "
            f"filter: {json.dumps(body)}"
        )
        assert "should" not in body["query"]["bool"], (
            "the pin must not be negotiable against any other clause"
        )


def test_a_tenant_without_a_pin_is_refused_and_nothing_is_sent():
    """The dangerous direction. An integration with nodes and credentials but
    no tenant filter would query the whole cluster, so it must not be queried
    at all — and the answer must say the location is *unknown*, not *nowhere*.
    """
    def handler(request):  # pragma: no cover - must never be called
        raise AssertionError(f"an unpinned query was sent to {request.url}")

    client = _client(handler)
    try:
        result = ps.host_prevalence(
            _integration(opensearch_tenant_value_list=[]),
            field="data.win.eventdata.serviceName", value="BadService",
            start=START, end=END, client=client,
        )
    finally:
        client.close()

    assert not result.answered
    assert "unknown, not nowhere" in result.describe()


def test_the_pin_cannot_be_omitted_from_the_call():
    """It is not a keyword with a default — there is no call without it."""
    with pytest.raises(TypeError):
        ps.host_prevalence(  # type: ignore[call-arg]
            field="data.win.eventdata.serviceName", value="x",
            start=START, end=END,
        )


# --- the floor ---------------------------------------------------------------

def test_a_truncated_host_list_is_a_floor_and_never_a_count():
    """`sum_other_doc_count > 0` means hosts exist beyond the returned buckets.
    The number gets small and stops looking like a sample, which is exactly how
    a truncation survives a collapse unnoticed."""
    result = _run(_Cluster(hosts=(("H1", 7), ("H2", 5)), other_docs=31), host_limit=2)

    assert result.hosts.complete is False
    count = result.hosts.count_value()
    assert is_absent(count) and count.kind == LOWER_BOUND
    assert count.raw == "2", "the floor travels with the absence"
    assert "at least 2 host(s)" in result.describe()


def test_a_complete_host_list_is_a_count():
    """The acceptance control for the test above. Without it the floor rule
    could pass while every answer was reported as a floor, which is useless in
    the other direction."""
    result = _run(_Cluster(hosts=(("H1", 7), ("H2", 5)), other_docs=0))

    assert result.hosts.complete is True
    assert result.hosts.count_value() == 2
    assert "2 host(s)" in result.describe()
    assert "at least" not in result.describe()


def test_a_failed_shard_makes_the_host_list_a_floor():
    """The documents a shard never returned were never grouped, so the distinct
    count is short by an unknown amount."""
    result = _run(_Cluster(shards_failed=1))
    assert result.hosts.complete is False
    assert is_absent(result.hosts.count_value())


def test_an_aggregation_that_did_not_come_back_is_not_zero_hosts():
    """`asked` separates "grouped, found nothing" from "never grouped". Both
    have an empty bucket list and only one is a measurement."""
    result = _run(_Cluster(agg=False))
    assert result.hosts.asked is False
    assert result.hosts.names == ()
    assert is_absent(result.hosts.count_value())


def test_an_empty_aggregation_is_a_real_answer_of_zero():
    """And its complement: a cluster that grouped and found nothing has
    measured something, and must not be reported as unknown."""
    result = _run(_Cluster(hosts=()))
    assert result.hosts.asked is True
    assert result.hosts.complete is True
    assert result.hosts.count_value() == 0


# --- the manager ---------------------------------------------------------------

def test_the_manager_is_excluded_from_the_hosts_and_counted_separately():
    """A forwarded document names the manager in `agent.name` and does not name
    the real host. Counting it as a host reports a machine that is not one;
    dropping it silently loses the fact that some occurrences have no host
    recorded at all.
    """
    cluster = _Cluster(forwarded=112)
    result = _run(cluster)

    aggs = [b for b in cluster.bodies if "aggs" in b]
    assert len(aggs) == 1, "exactly one host enumeration is expected"
    must_not = aggs[0]["query"]["bool"]["must_not"]
    assert must_not == [{"term": {"agent.id": ps.MANAGER_AGENT_ID}}], (
        "the host enumeration must exclude manager-forwarded documents"
    )

    assert result.forwarded.matched == 112
    assert "112 forwarded document(s) whose host is not recorded" in result.describe()


def test_the_host_enumeration_aggregates_on_the_agent_name():
    cluster = _Cluster()
    _run(cluster)
    agg = [b for b in cluster.bodies if "aggs" in b][0]
    assert agg["aggs"]["values"]["terms"]["field"] == ps.HOST_FIELD
    assert agg["size"] == 0, "a prevalence question must fetch no documents"


# --- the shaping seam ----------------------------------------------------------

def test_a_windows_path_value_is_re_escaped_on_the_way_out():
    r"""The reason the shaping module was ported, exercised through the helper
    rather than against the rules directly. Stored events carry two backslashes
    where Windows has one (98.8% of image values), so an unshaped `term` on a
    process path matches nothing and prevalence reads as zero.
    """
    cluster = _Cluster()
    _run(cluster, field="data.win.eventdata.image", value=r"C:\Windows\cmd.exe")

    term = None
    for candidate in cluster.bodies[0]["query"]["bool"]["filter"]:
        if "term" in candidate and "data.win.eventdata.image" in candidate["term"]:
            term = candidate["term"]["data.win.eventdata.image"]
    assert term == "C:" + "\\" * 2 + "Windows" + "\\" * 2 + "cmd.exe", repr(term)


def test_a_keyword_suffix_in_the_caller_s_field_is_stripped():
    """A caller arriving from Elasticsearch habit would otherwise query a
    subfield no Wazuh field has, and read the resulting zero as absence."""
    cluster = _Cluster()
    _run(cluster, field="data.win.eventdata.serviceName.keyword", value="x")

    names = [
        key for candidate in cluster.bodies[0]["query"]["bool"]["filter"]
        if "term" in candidate for key in candidate["term"]
    ]
    assert "data.win.eventdata.serviceName" in names
    assert not any(n.endswith(".keyword") for n in names)


# --- failure is unknown, not nowhere --------------------------------------------

def test_an_unreadable_cluster_is_unknown_rather_than_no_prevalence():
    """The single most important property of the whole stage: `check_failed`
    with the reason, never "the value was seen nowhere" — which is a conclusion
    an analyst acts on."""
    def handler(request):
        if request.url.path.startswith("/_cat/indices"):
            return httpx.Response(200, json=[{"index": "wazuh-alerts-4.x-2026.10.22"}])
        raise httpx.ConnectError("connection refused")

    client = _client(handler)
    try:
        result = ps.host_prevalence(
            _integration(), field="data.win.eventdata.serviceName",
            value="BadService", start=START, end=END, client=client,
        )
    finally:
        client.close()

    assert not result.answered
    assert "unknown — not nowhere" in result.describe()
    assert result.hosts.count_value() is not None
    assert is_absent(result.hosts.count_value())


def test_the_password_never_appears_in_a_refusal():
    """A refusal carries the cluster's error text, and httpx puts the URL —
    which can carry basic auth — into its exceptions."""
    def handler(request):
        if request.url.path.startswith("/_cat/indices"):
            return httpx.Response(200, json=[{"index": "wazuh-alerts-4.x-2026.10.22"}])
        raise httpx.ConnectError("refused for https://admin:hunter2@os-1:9200/_count")

    client = _client(handler)
    try:
        result = ps.host_prevalence(
            _integration(), field="data.win.eventdata.serviceName",
            value="BadService", start=START, end=END, client=client,
        )
    finally:
        client.close()

    assert "hunter2" not in json.dumps(result.as_json())
