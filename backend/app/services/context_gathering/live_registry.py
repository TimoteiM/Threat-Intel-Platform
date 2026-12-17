"""The sources a tenant can actually be queried on, for the gathering loop.

`loop._resolve` says the registry "in production is built from
`client_sources.sources_for(tenant_id, scope=...)`". That is the intended
authoring surface and it is **empty by design**: `/config/client-sources.yaml`
is 5,295 bytes of comments, `version: 1`, and the sentence "No clients. This
is deliberate... the client list is populated from what the deployment owner
provides." Measured 2026-12-17 — `load()` returns zero tenants, so
`sources_for` returns `()` for every client including c00.

Building the registry from it would therefore give the loop nothing to ask,
for everyone, and the loop would report a clean empty record. That is the
absence-as-value failure this codebase keeps finding: "this client has no
sources" is a very different claim from "nobody has filled in the map".

So the registry is built from the stores that actually gate a query today —
the same ones the alert path itself obeys:

    siem   `opensearch_tenants.integration_for(tenant_id)`, the per-tenant
           `OPENSEARCH_TENANT_<ID>_*` group. This is what
           `collect_for_alert` consults, so a registry built on it can never
           promise a query the retrieval would then refuse.

    edr    not wired here. Falcon has a `tenant_integrations` row for c00,
           but `FalconSource` has not been exercised against the live API
           from this path, and a source that silently answers nothing is
           worse than a declared absence.

**Every kind that is not in the registry comes back with a reason.** The
caller gets `(registry, absences)` rather than a dict it has to interpret: a
bare empty registry cannot say whether a client has no log store or whether
the lookup failed, and the loop's record is read by an analyst deciding
whether to trust a verdict.

When the source map is populated, this module is where that takes over, and
`client_sources.reconcile()` already exists to report the difference between
the file and the rows.
"""

from __future__ import annotations

import logging
from typing import Any

_logger = logging.getLogger(__name__)


def build(
    tenant_id: str,
    *,
    alert_time: Any,
    window_minutes: int | None = None,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """`(registry, absences)` for one tenant.

    `alert_time` is required and is not defaulted to `now`: `SiemSource`
    builds its window around it, and a window centred on the wrong moment
    returns a confident answer about the wrong hours. The source itself
    declares the same requirement for the same reason.
    """
    from app.services.absence import CHECK_FAILED, OUT_OF_SCOPE, absent
    from app.services.context_gathering import playbook as pb
    from app.services.context_gathering.siem_source import SiemSource
    from app.services.opensearch_tenants import integration_for, unavailable_reason

    registry: dict[str, Any] = {}
    absences: list[dict[str, Any]] = []

    if alert_time is None:
        # Refused rather than defaulted. Every template this loop runs is
        # anchored on the alert's own time.
        absences.append(
            absent(
                CHECK_FAILED,
                "This alert has no event time, so no window can be built "
                "around it. Nothing was queried.",
                raw=str(tenant_id),
            ).as_json()
        )
        return registry, absences

    try:
        integration = integration_for(tenant_id)
    except Exception as exc:  # noqa: BLE001
        _logger.warning("SIEM integration lookup failed for %s: %s", tenant_id, exc)
        integration = None
        absences.append(
            absent(
                CHECK_FAILED,
                f"The log store configuration for {tenant_id!r} could not be "
                f"read, so whether it could have answered is unknown: {exc}",
                raw=str(tenant_id),
            ).as_json()
        )
    else:
        if getattr(integration, "configured", False):
            registry[pb.SIEM] = SiemSource(
                tenant_id=tenant_id,
                alert_time=alert_time,
                **({"window_minutes": int(window_minutes)}
                   if window_minutes is not None else {}),
            )
        else:
            absences.append(
                absent(OUT_OF_SCOPE, unavailable_reason(tenant_id),
                       raw=str(tenant_id)).as_json()
            )

    absences.append(
        absent(
            OUT_OF_SCOPE,
            "No EDR source is wired into this stage yet, so endpoint "
            "telemetry was not consulted. Templates needing it are reported "
            "as skipped rather than answered empty.",
            raw=pb.EDR,
        ).as_json()
    )
    return registry, absences
