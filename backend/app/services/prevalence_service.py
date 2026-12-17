r"""Where else has this value appeared — the estate-wide question.

Backlog 55 step 2. The log context answers *what happened around this alert*:
`collect_for_alert` takes `entity_host` and `entity_user` and nothing else, so
it can never answer *where else does this value occur*. Every estate-wide
question needs a different call — service prevalence, pipe prevalence, the
SIEM half of hash prevalence — and this module is that call.

**The tenant pin is mandatory and it is mandatory structurally.** The helper
takes a `TenantIntegration` positionally and refuses one that is not
`configured`, and `configured` already requires a tenant field *and* at least
one value. There is no parameter to forget and no default to inherit. The
reason is in `opensearch_tenants`' own docstring: an unpinned query against a
shared cluster does not error, it returns another customer's logs under this
customer's alert. `build_query` in the log-context service pins with
`if tenant_field and tenant_values:` — correct for its caller, which always
has both, but the pin is optional in the signature and that is the shape
backlog 55 asked not to repeat. Here, no pin means no query.

**A value seen on the manager is not a value seen on a host.** A Wazuh alert
forwarded by the manager carries the manager in `agent.name` with `agent.id`
`000`, so counting distinct `agent.name` would report the manager as one more
machine — and on a forwarded document the real host is not named at all. Those
documents are excluded from the host enumeration and counted separately, so
the reader sees "4 hosts, and 112 forwarded documents whose host is not
recorded" rather than "5 hosts" or a quietly smaller number.

**Three calls, declared.** A playbook row states its cost before it runs, and
so does this:

1. `count()` — how many documents carry the value;
2. `distinct_values()` — which hosts, excluding forwarded documents;
3. `count()` — how many documents were forwarded.

None fetches a document. The cost is the matching, not the reading.

**Every number carries whether it is the whole number.** `Coverage` and
`DistinctValues` both refuse to hand back a bare int when the answer is a
floor, so a truncated host list cannot be printed as a host count. That is the
defect the whole of backlog 55 is about: "at least 10" presented as "10 hosts".
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field as dataclass_field
from datetime import datetime, timezone
from typing import Any

from app.services import opensearch_client as osc
from app.services import opensearch_query_shaping as qs
from app.services.absence import CHECK_FAILED, absent
#: The agent id a Wazuh manager forwards under. Imported rather than restated,
#: so there is one spelling of it in the platform.
from app.services.alert_field_service import MANAGER_AGENT_ID
from app.services.opensearch_tenants import TenantIntegration

logger = logging.getLogger(__name__)

#: How many distinct hosts to enumerate. Above this the answer becomes a floor
#: and says so, rather than being silently cut: the populations backlog 55
#: sizes are 207 and 1,005 events, so 50 names is room to breathe and small
#: enough that an analyst can read the list.
DEFAULT_HOST_LIMIT = 50

#: The field that identifies the machine. Measured present on 100.0% of stored
#: events (`context_gathering/siem_source`).
HOST_FIELD = "agent.name"


@dataclass(frozen=True)
class Prevalence:
    """Where one value appeared across one tenant's estate, in one window.

    Read `hosts.count_value()` and `documents.matched_value()` rather than
    `len(hosts.values)` and `documents.matched`: the first pair hands back an
    absence when the answer is a floor, and the second pair cannot.
    """

    tenant_id: str
    field: str
    value: str
    start: datetime
    end: datetime
    #: How many documents carry the value. `Coverage`, so an uncounted or
    #: partial answer cannot be read as a number.
    documents: osc.Coverage = dataclass_field(default_factory=osc.Coverage)
    #: Which hosts carried it, forwarded documents excluded.
    hosts: osc.DistinctValues = dataclass_field(
        default_factory=lambda: osc.DistinctValues(field=HOST_FIELD)
    )
    #: Documents forwarded by the manager, whose host is not recorded. A
    #: `Coverage` for the same reason as `documents`.
    forwarded: osc.Coverage = dataclass_field(default_factory=osc.Coverage)
    #: Set when the question could not be asked at all. The whole answer is
    #: then this and nothing else.
    refusal: dict[str, Any] | None = None
    indices_searched: tuple[str, ...] = ()

    @property
    def answered(self) -> bool:
        return self.refusal is None

    def describe(self) -> str:
        """One line an analyst reads, which never states a floor as a count."""
        if self.refusal is not None:
            return str(self.refusal.get("reason") or "the question was not asked")
        hosts = self.hosts.count_value()
        docs = self.documents.matched_value()
        host_text = (
            f"at least {len(self.hosts.values)} host(s)"
            if not isinstance(hosts, int) else f"{hosts} host(s)"
        )
        doc_text = (
            f"at least {self.documents.matched} document(s)"
            if not isinstance(docs, int) else f"{docs} document(s)"
        )
        line = f"{self.field}={self.value!r}: {doc_text} on {host_text}"
        forwarded = self.forwarded.matched
        if forwarded:
            line += (
                f", plus {forwarded} forwarded document(s) whose host is not "
                f"recorded"
            )
        return line

    def as_json(self) -> dict[str, Any]:
        return {
            "tenant_id": self.tenant_id,
            "field": self.field,
            "value": self.value,
            "window": {
                "start": self.start.isoformat() if self.start else None,
                "end": self.end.isoformat() if self.end else None,
            },
            "documents": self.documents.as_json(),
            "hosts": self.hosts.as_json(),
            "forwarded_documents": self.forwarded.as_json(),
            "indices_searched": list(self.indices_searched),
            "refusal": self.refusal,
            "description": self.describe(),
        }


def _refused(
    integration: TenantIntegration, field: str, value: str,
    start: datetime, end: datetime, reason: str,
) -> Prevalence:
    return Prevalence(
        tenant_id=getattr(integration, "tenant_id", "") or "",
        field=field, value=value, start=start, end=end,
        refusal=absent(CHECK_FAILED, reason, raw=field).as_json(),
    )


def build_prevalence_query(
    integration: TenantIntegration,
    *,
    field: str,
    value: str,
    start: datetime,
    end: datetime,
    exclude_forwarded: bool = False,
    only_forwarded: bool = False,
) -> dict[str, Any] | qs.ShapingRefusal:
    """The pinned query for one value in one window, shaped.

    **The pin is a `filter`, never a `should`.** A query that can return
    another tenant's documents when some other clause happens to match is not
    pinned at all — the log-context service's own comment, and it applies
    harder here, because this query is not restricted to one host.

    Shaped through `opensearch_query_shaping`, which is what makes a value
    carrying backslashes match: stored events are doubled-backslash on 98.8%
    of image values, so a `term` on a process path written the natural way
    matches nothing. This is the first caller of that module and the reason it
    was ported.
    """
    timestamp_field = str(
        getattr(integration, "opensearch_timestamp_field", "timestamp") or "timestamp"
    )
    filters: list[dict[str, Any]] = [
        {
            "range": {
                timestamp_field: {
                    "gte": start.astimezone(timezone.utc).isoformat(),
                    "lte": end.astimezone(timezone.utc).isoformat(),
                    "format": "strict_date_optional_time",
                }
            }
        },
        {
            "terms": {
                integration.opensearch_tenant_field:
                    list(integration.opensearch_tenant_value_list),
            }
        },
        {"term": {field: value}},
    ]
    if only_forwarded:
        filters.append({"term": {"agent.id": MANAGER_AGENT_ID}})

    clause: dict[str, Any] = {"bool": {"filter": filters}}
    if exclude_forwarded:
        clause["bool"]["must_not"] = [{"term": {"agent.id": MANAGER_AGENT_ID}}]

    shaped = qs.shape_query({"query": clause})
    if isinstance(shaped, qs.ShapingRefusal):
        return shaped
    return shaped["query"]


def host_prevalence(
    integration: TenantIntegration,
    *,
    field: str,
    value: str,
    start: datetime,
    end: datetime,
    client: Any = None,
    host_limit: int = DEFAULT_HOST_LIMIT,
) -> Prevalence:
    """On how many of this tenant's hosts has `field` held `value`.

    `integration` is positional and required: it carries the pin, and there is
    no form of this call without one.

    Never raises for a cluster problem. An unreadable cluster comes back as a
    refusal naming the reason — `unknown`, not `no prevalence` — because this
    answer feeds a verdict and "the value was seen nowhere" is a conclusion
    people act on.
    """
    if integration is None or not getattr(integration, "configured", False):
        tenant = getattr(integration, "tenant_id", None) or "(none)"
        return _refused(
            integration or TenantIntegration(tenant_id=""), field, value, start, end,
            f"Tenant {tenant} has no configured OpenSearch integration with a "
            f"tenant pin, so no estate-wide query was sent. Where this value "
            f"appears is unknown, not nowhere.",
        )
    if not field or not value:
        return _refused(
            integration, field, value, start, end,
            "A prevalence question needs both a field and a value; one was "
            "empty, so nothing was asked.",
        )

    owns_client = client is None
    if owns_client:
        client = osc.safe_client(integration)
        if client is None:
            return _refused(
                integration, field, value, start, end,
                f"An OpenSearch client could not be built for tenant "
                f"{integration.tenant_id}, so where this value appears is "
                f"unknown.",
            )

    try:
        try:
            indices = osc.describe_indices(
                pattern=str(integration.opensearch_index_pattern),
                start=start, end=end, client=client,
            )
        except osc.OpenSearchError as exc:
            return _refused(
                integration, field, value, start, end,
                f"The indices for this window could not be listed "
                f"({osc.redact(exc)[:160]}), so nothing was asked.",
            )

        base = build_prevalence_query(
            integration, field=field, value=value, start=start, end=end,
        )
        if isinstance(base, qs.ShapingRefusal):
            return _refused(integration, field, value, start, end, base.text)
        without_forwarded = build_prevalence_query(
            integration, field=field, value=value, start=start, end=end,
            exclude_forwarded=True,
        )
        forwarded_only = build_prevalence_query(
            integration, field=field, value=value, start=start, end=end,
            only_forwarded=True,
        )
        # Both were built from the same inputs as `base`, which shaped cleanly,
        # so a refusal here would be a defect in this module rather than in the
        # caller's field or value. Indexed, not `.get()`-ed: if the invariant
        # ever breaks, it breaks loudly.
        assert not isinstance(without_forwarded, qs.ShapingRefusal)
        assert not isinstance(forwarded_only, qs.ShapingRefusal)

        try:
            documents = client.count(indices=indices, query=base)
            hosts = client.distinct_values(
                indices=indices, query=without_forwarded,
                field=HOST_FIELD, limit=host_limit,
            )
            forwarded = client.count(indices=indices, query=forwarded_only)
        except osc.OpenSearchError as exc:
            return _refused(
                integration, field, value, start, end,
                f"The cluster could not be read ({osc.redact(exc)[:160]}), so "
                f"where this value appears is unknown — not nowhere.",
            )

        return Prevalence(
            tenant_id=integration.tenant_id,
            field=field, value=value, start=start, end=end,
            documents=documents, hosts=hosts, forwarded=forwarded,
            indices_searched=tuple(indices),
        )
    finally:
        if owns_client:
            try:
                client.close()
            except Exception:  # noqa: BLE001 - closing must not fail the answer
                logger.debug("prevalence: client close failed", exc_info=True)
