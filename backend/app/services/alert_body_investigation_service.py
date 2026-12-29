"""
Alert body investigation service.

Takes a raw alert body, extracts its indicators, and answers each one:

    domain / url  → a full investigation (every collector incl. VirusTotal, the
                    AI analyst, a stored report) — reusing a recent concluded one
                    when the platform already knows the value
    ip            → inline collectors + the IP Lookup tool (AbuseIPDB, ThreatFox)
    hash          → inline collectors (VirusTotal, OpenCTI, threat feeds)

The inline path uses the same collector classes the single-observable
investigations use; the domain/url path is the very same pipeline an analyst
starts by hand, so an alert-derived domain lands in the investigations list with
its own report.

The whole alert body is additionally sent through the AI Assistant
(alert_analysis mode, with its sanitisation) so the run carries an analyst-level
reading of the alert alongside the per-indicator evidence.

The output is intentionally machine-first. `reports` is the exported list:

    [ {ai_assistant report}, {indicator report}, {indicator report}, … ]

External platforms that push alert bodies to us receive exactly this structure
back, so the contract is versioned with ALERT_REPORT_SCHEMA_VERSION.
"""

from __future__ import annotations

import json
import logging
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from typing import Any, Callable, Iterable

from app.collectors.registry import get_collector, get_collectors_for_type
from app.config import get_settings
from app.services.alert_body_ai_service import run_alert_body_ai_analysis
from app.services.opencti_hygiene import is_hygiene_match
from app.services import alert_detection_history
from app.services.alert_indicator_summary_service import build_analysis_digest, build_indicator_summary
from app.services.alert_finding_builder import build_indicator_findings
from app.services.alert_ioc_extraction_service import (
    DEFAULT_MAX_INDICATORS,
    extract_alert_indicators,
)
from app.services.alert_investigation_spawn_service import (
    build_investigation_report,
    load_outcomes_sync,
    should_spawn,
    spawn_investigation,
    spawn_types,
    wait_for_investigation,
)
from app.services.attack_ai_service import propose_attack_techniques
from app.services.reverdict_service import enrol_indicators as enrol_watchlist_indicators
from app.services.attack_assessment_service import assess_attack
from app.services.exclusion_service import (
    apply_to_indicators as apply_exclusions,
    load_matcher_sync as load_exclusion_matcher_sync,
    record_hits_sync as record_exclusion_hits_sync,
)
from app.services.indicator_history_service import (
    annotate_indicators,
    find_prior_investigations_sync,
    history_key,
    is_reusable,
    pairs_from_indicators,
)
from app.services.endpoint_event_service import build_event_report, parse_endpoint_events
from app.services.ip_lookup_service import lookup_ip_with_history, perform_ip_lookup

logger = logging.getLogger(__name__)

ALERT_REPORT_SCHEMA_VERSION = "1.0"

# Collectors that submit samples/scans or burn scarce quota are opt-in: an alert
# body can carry dozens of indicators, so they are never run by default.
# Offered but never run automatically on an alert body. CAPE joins them for a
# measured reason: for a hash the collector queries CAPE, and CAPE throttles to
# roughly one request every five seconds, so an alert carrying several hashes
# would spend most of its run in backoff. An analyst can still tick it.
OPT_IN_COLLECTORS = frozenset({"hybrid_analysis", "brave_osint", "cape"})

# Collectors restricted to specific observable types regardless of what the
# caller asks for. VirusTotal's free tier is 4 requests/min · 500/day, and an
# alert body fans out over many indicators — VT is therefore spent only on file
# hashes, where no other source gives a multi-engine verdict. Domains, URLs and
# IPs already run through DNS/WHOIS/ASN/intel/threat-feeds/URLScan/OpenCTI.
# Controlled by settings.alert_vt_hash_only.
VT_ONLY_OBSERVABLE_TYPES = frozenset({"hash", "file"})

# Indicator type → observable_type understood by the collector registry.
OBSERVABLE_TYPE_BY_INDICATOR = {
    "url": "url",
    "domain": "domain",
    "ip": "ip",
    "hash": "hash",
}

MAX_PARALLEL_INDICATORS = 4
MAX_PARALLEL_COLLECTORS = 5

_MALICIOUS_THRESHOLD = 70
_SUSPICIOUS_THRESHOLD = 35


def _supported_collectors_for(observable_type: str) -> set[str]:
    """Collectors that support the type, minus the ones quota rules hold back."""
    supported = set(get_collectors_for_type(observable_type))
    if "vt" in supported and get_settings().alert_vt_hash_only:
        if observable_type not in VT_ONLY_OBSERVABLE_TYPES:
            supported.discard("vt")
    return supported


def default_collectors_for(observable_type: str) -> list[str]:
    """Baseline collector selection for one observable type (heavy ones excluded)."""
    settings = get_settings()
    supported = _supported_collectors_for(observable_type)
    selected = [
        name
        for name in settings.default_collectors_list
        if name in supported and name not in OPT_IN_COLLECTORS
    ]
    # OpenCTI is not part of DEFAULT_COLLECTORS but is cheap and highly relevant
    # for alert triage, so include it whenever it supports the type.
    if "opencti" in supported and "opencti" not in selected:
        selected.append("opencti")
    return selected


def resolve_collectors(observable_type: str, requested: Iterable[str] | None) -> list[str]:
    """Intersect the requested collectors with those supporting the observable type."""
    supported = _supported_collectors_for(observable_type)
    requested_list = [str(name).strip() for name in (requested or []) if str(name).strip()]
    if not requested_list:
        return default_collectors_for(observable_type)
    selected: list[str] = []
    for name in requested_list:
        if name in supported and name not in selected:
            selected.append(name)
    return selected


def run_alert_body_investigation(
    *,
    alert_body: str,
    run_id: str | None = None,
    # Log events already retrieved for this alert, plus everything needed to
    # rank them. Passed in rather than fetched here so the ordering is explicit:
    # the logs must exist before the analyst runs, or the verdict is written
    # without them — which is exactly what used to happen.
    log_context: dict | None = None,
    title: str | None = None,
    context: str | None = None,
    requested_collectors: list[str] | None = None,
    max_indicators: int = DEFAULT_MAX_INDICATORS,
    run_ip_lookup: bool = True,
    run_ai: bool = True,
    include_raw_evidence: bool = False,
    persist_ip_lookup_history: bool = True,
    collector_timeout: int | None = None,
    ai_model: str | None = None,
    #: Which job this is, for model selection: an alert that arrived over an
    #: API key and one a signed-in analyst submitted are the same pipeline but
    #: not the same decision, and only the caller knows which.
    ai_purpose: str | None = None,
    #: The host this alert is about, from the run's own column where ingest
    #: wrote it. Passed in rather than read from `log_context`, which carries
    #: `entity_host` only when log collection resolved one: on the AMSI run the
    #: column held `EXP-4CHWTG3` and the log context held `None`, so the loop
    #: refused every log test for want of a host it already had.
    entity_host: str | None = None,
    #: When the alert fired, from the run's own column. Same reasoning as
    #: `entity_host`: the log context carries a time only when collection
    #: resolved one, and a loop that falls back to "now" searches a window the
    #: alert has nothing to do with.
    event_time: "datetime | None" = None,
    #: Called with the analysis loop's whole state after each of its stages,
    #: so the caller can persist it and the page polling this run can show the
    #: work as it happens. Supplied by the caller because this service holds no
    #: database session — see `alert_analysis_loop.run_loop`.
    loop_progress: Callable[[dict[str, Any]], None] | None = None,
    #: The progress state the caller has already published. Filled in here as
    #: the pipeline passes each pre-loop milestone, then handed to the loop,
    #: so the page shows one view of the whole run instead of a panel that
    #: appears a third of the way through.
    loop_state: dict[str, Any] | None = None,
    is_cancelled: Callable[[], bool] | None = None,
    reuse_prior_investigations: bool | None = None,
    prior_investigation_lookup: Callable[[list[tuple[str, str]]], dict[str, Any]] | None = None,
    spawn_investigations: bool | None = None,
    alert_fields: dict[str, Any] | None = None,
    #: The customer this alert belongs to. Per-tenant integrations resolve
    #: their credentials from it, so an alert run without it gets the
    #: platform-wide collectors only — which is the state every run was in
    #: before this was threaded through.
    tenant_id: str | None = None,
    #: Which detection produced this alert, as the run row records it. Used
    #: only to look up what this platform already concluded about the same
    #: detection for the same customer — see `alert_detection_history`. Both
    #: optional: a run that carries neither simply gets no history block.
    detection_rule_id: str | None = None,
    detection_name: str | None = None,
) -> dict[str, Any]:
    """
    Extract indicators from `alert_body` and investigate each one.

    Returns the aggregated run payload. `reports` is the reusable list-of-JSON
    output described in the module docstring: the AI assistant analysis of the
    whole alert first, then one report per indicator.
    """
    started = datetime.now(timezone.utc)
    t_start = time.perf_counter()
    settings = get_settings()
    timeout = int(collector_timeout or settings.collector_timeout)
    investigation_ref = f"alert-body:{run_id}" if run_id else "alert-body"

    _loop_mark("extraction", "running", loop_state, loop_progress)
    extraction = extract_alert_indicators(alert_body, max_indicators=max_indicators)
    indicators = extraction["indicators"]
    _loop_mark(
        "extraction", "complete" if indicators else "empty", loop_state, loop_progress,
        detail=f"{len(indicators)} indicator(s) from {len(alert_body)} characters",
    )
    _loop_mark(
        "collectors", "running" if indicators else "empty", loop_state, loop_progress,
        detail=None if indicators else "no indicator was worth collecting on",
    )

    # The exclusion list answers before anything else does. The API applied it
    # too, but the worker re-extracts from the stored body, so without this pass
    # an excluded indicator would be collected anyway — and the list may have
    # grown between the alert arriving and the run starting.
    exclusion_matcher = load_exclusion_matcher_sync()

    # The same reasoning as the indicator pass below, which was never applied to
    # the alert-level suppression: the API decided this alert was suppressed and
    # wrote that on the run, but the worker rebuilds the indicator list from the
    # stored body and inherited none of it. So a suppressed alert was recorded
    # as suppressed and then investigated anyway — 653 of 664 runs, 3,828
    # indicator reports and 186 spawned investigations after the analyst had
    # already said the rule was noise.
    #
    # Re-evaluated here rather than passed in as a flag, so a suppression added
    # between the alert arriving and the run starting is honoured too.
    alert_suppression = (
        exclusion_matcher.match_alert(alert_fields) if isinstance(alert_fields, dict) and alert_fields else None
    )
    if alert_suppression is not None:
        for item in indicators:
            item["investigable"] = False
        extraction["investigable_total"] = 0
        logger.info(
            "Alert-body run %s suppressed by exclusion %s — no indicator will be investigated",
            run_id,
            alert_suppression.get("id"),
        )
        # Counted, so the exclusion list can show the suppression working. Alert
        # suppressions recorded no hits at all before this, which left an
        # analyst no way to tell a working rule from a broken one.
        record_exclusion_hits_sync([str(alert_suppression.get("id"))])

    excluded_total = apply_exclusions(indicators, exclusion_matcher)
    if excluded_total:
        extraction["investigable_total"] = sum(1 for item in indicators if item.get("investigable"))
        record_exclusion_hits_sync(
            item["exclusion"]["id"] for item in indicators if item.get("exclusion")
        )
    extraction["excluded_total"] = excluded_total

    # Endpoint telemetry (Sysmon/EDR) carries almost nothing to look up, but the
    # process story itself is the evidence — parse it and score its behaviour.
    event_reports = [
        build_event_report(
            event,
            schema_version=ALERT_REPORT_SCHEMA_VERSION,
            started_at=started.isoformat(),
            completed_at=datetime.now(timezone.utc).isoformat(),
        )
        for event in parse_endpoint_events(alert_body)
    ]


    # Has the platform already investigated these exact indicators? A recent
    # concluded investigation answers the question without touching a collector.
    max_age_days = int(settings.alert_prior_investigation_max_age_days)
    reuse = (
        settings.alert_reuse_prior_investigations
        if reuse_prior_investigations is None
        else bool(reuse_prior_investigations)
    )
    lookup = prior_investigation_lookup or find_prior_investigations_sync
    history: dict[str, Any] = {}
    if indicators:
        try:
            history = lookup(pairs_from_indicators(indicators)) or {}
        except Exception as exc:  # never let history lookup break a run
            logger.warning("Prior-investigation lookup unavailable: %s", exc)
            history = {}
        annotate_indicators(indicators, history, max_age_days=max_age_days)

    reports: list[dict[str, Any]] = [None] * len(indicators)  # type: ignore[list-item]
    pending: list[tuple[int, dict[str, Any]]] = []

    for index, indicator in enumerate(indicators):
        observable_type = OBSERVABLE_TYPE_BY_INDICATOR.get(str(indicator.get("type")))
        if indicator.get("exclusion"):
            reports[index] = _excluded_report(indicator, observable_type or str(indicator.get("type")))
            continue
        if not indicator.get("investigable") or not observable_type:
            reports[index] = _skipped_report(
                indicator,
                reason=str(
                    indicator.get("skip_reason") or "unsupported_indicator_type"
                ),
            )
            continue
        prior = history.get(history_key(str(indicator.get("type")), str(indicator.get("value") or "")))
        if reuse and is_reusable(prior, max_age_days=max_age_days):
            reports[index] = _reused_report(indicator, observable_type, prior)
            continue
        pending.append((index, indicator))

    # Spawned investigations run in the worker queue; the alert run waits for all
    # of them, but never past this deadline — anything still going is reported as
    # "investigating" and hydrated on the next read of the run.
    investigation_deadline = time.monotonic() + float(settings.alert_investigation_wait_seconds)

    if pending:
        workers = min(MAX_PARALLEL_INDICATORS, len(pending))
        with ThreadPoolExecutor(max_workers=workers, thread_name_prefix="alert-ioc") as pool:
            futures = {
                pool.submit(
                    _investigate_indicator,
                    indicator,
                    investigation_ref=investigation_ref,
                    requested_collectors=requested_collectors,
                    run_ip_lookup=run_ip_lookup,
                    include_raw_evidence=include_raw_evidence,
                    persist_ip_lookup_history=persist_ip_lookup_history,
                    timeout=timeout,
                    is_cancelled=is_cancelled,
                    context=context,
                    spawn_investigations=spawn_investigations,
                    investigation_deadline=investigation_deadline,
                    tenant_id=tenant_id,
                ): index
                for index, indicator in pending
            }
            for future, index in futures.items():
                try:
                    reports[index] = future.result()
                except Exception as exc:  # defensive — _investigate_indicator traps its own errors
                    logger.exception("Alert indicator investigation crashed: %s", exc)
                    reports[index] = _failed_report(indicators[index], error=f"{type(exc).__name__}: {exc}")

    # The AI runs last, on the alert text *and* what the collectors found. It used
    # to run alongside them, which meant the narrative could name a hash but never
    # say whether anything flagged it. The run takes longer for a better read.
    _loop_mark(
        "collectors", "complete" if indicators else "empty", loop_state, loop_progress,
        detail=f"{len([r for r in reports if r])} report(s)" if indicators else None,
    )
    indicator_summary = build_indicator_summary(reports)
    ai_report: dict[str, Any] | None = None
    # The exclusion list decides which indicators are worth *collecting on*. It
    # says nothing about whether the alert is worth reading: an alert whose only
    # extracted indicators were our own domain and an RFC1918 address is still a
    # detection that fired on an endpoint, and the analyst opening it needs the
    # narrative most of all — there is no collector output to fall back on.
    # This used to skip the analysis whenever nothing was collected, which is
    # why those runs show no assistant report at all.
    # Built before the call so the selection summary is recorded whether or not
    # the model answers: "what did we decide to send" is an audit fact, not a
    # by-product of a successful analysis.
    # The extracted indicators are handed over too: without them the process,
    # domain and hash pivots were never populated, so the only tie an event
    # could have to its alert was the device it ran on — which every retrieved
    # event shares.
    # One boundary for this run, used in both directions: it tokenises the
    # events that go out and restores the answer that comes back. It has to be
    # the same object — a token carries the fingerprint of the map that minted
    # it, so a second boundary cannot resolve the first one's tokens, and
    # `restore` is deliberately forgiving and would leave them standing in the
    # analyst's report rather than complain. Measured: a fresh map over
    # already-tokenised records mints nothing at all.
    #
    # In memory, not persisted. The map's only consumer is the restore a few
    # lines below, inside this same call, so there is nothing for a row to
    # outlive — and the report stored at the end carries real names, exactly
    # as it does today.
    from app.services import token_boundary as _tb

    log_boundary = _tb.in_memory(
        tenant_id=str(tenant_id or "unassigned"),
        # `run_id` is optional on this entry point. The scope only has to be
        # stable for the length of this call — tokenise and restore both
        # happen inside it — so a run without an id gets a literal rather
        # than the string "None", which would read as an id that exists.
        investigation_id=str(run_id) if run_id else "alert-body-no-run-id",
    )
    log_digest, log_selection = _build_log_digest(
        log_context, alert_body, alert_fields, indicators=indicators,
        boundary=log_boundary,
    )

    # What this platform already concluded about the same detection for the
    # same customer. Built here rather than inside the AI service because the
    # count is worth recording whether or not the analysis runs: it is a
    # statement about the run, and a report that says "benign, as the other
    # 105 were" needs the 105 stored next to it to be auditable.
    detection_history: dict[str, Any] = {}
    detection_history_digest = ""
    if detection_rule_id or detection_name:
        detection_history = alert_detection_history.counts_sync(
            rule_id=detection_rule_id,
            detection_name=detection_name,
            tenant_id=tenant_id,
            # This run is already in the table by the time the worker gets
            # here, and a base rate that includes the alert it is being used
            # to judge is circular.
            exclude_run_id=run_id,
        )
        detection_history_digest = alert_detection_history.digest(detection_history)

    # The loop runs BEFORE the report and its findings go into the report's
    # prompt, which is the whole point of the ordering: the report should be
    # written over hypotheses that were tested against the estate, not
    # alongside them. It is enrichment — `run_loop` traps its own failures and
    # a failed loop leaves `analysis_loop["status"] == "failed"` rather than
    # costing the analysis.
    # Defaults to the state the page is already showing, not to {}. With the
    # loop disabled the payload would otherwise overwrite the preflight stages
    # the analyst watched finish, and the panel would vanish at the end of the
    # run — the same disappearing act this view was built to stop.
    analysis_loop: dict[str, Any] = loop_state or {}
    analysis_loop_digest = ""
    if run_ai and getattr(get_settings(), "alert_analysis_loop_enabled", True):
        from app.services import alert_analysis_loop as loop_service

        analysis_loop = loop_service.run_loop(
            # The alert as written. The loop's own model calls are protected by
            # `_default_call_model`'s caller — see the note there — and the
            # tests it proposes are refused if they come back carrying a token.
            alert_body=alert_body,
            alert_digest=detection_history_digest,
            tenant_id=tenant_id,
            # The column first, the log context second. Both can be absent
            # and the loop records that honestly rather than searching the
            # estate unscoped.
            entity_host=entity_host or (log_context or {}).get("entity_host"),
            alert_time=_loop_window_anchor(
                alert_body, event_time=event_time, log_context=log_context
            ),
            enrichment_summary=_loop_enrichment_summary(reports),
            playbook_questions=_loop_playbook_questions(alert_fields),
            # The run's own boundary, the same one the report and the log
            # digest use. A fresh one would mint tokens nothing can resolve.
            protect=lambda text: _tb.protect_outbound(text, boundary=log_boundary),
            # The state the page is already showing, so the rounds append to
            # the preflight stages the analyst watched rather than replacing
            # them with a fresh skeleton.
            state=loop_state,
            on_progress=loop_progress,
            max_rounds=int(
                getattr(get_settings(), "alert_analysis_loop_max_rounds", 2)
            ),
        )
        analysis_loop_digest = loop_service.digest(analysis_loop)
    elif loop_state:
        # Disabled, and said so rather than left looking unfinished.
        loop_state["status"] = "complete"
        loop_state["disabled"] = True
        _loop_emit(loop_state, loop_progress)

    if run_ai:
        try:
            ai_report = run_alert_body_ai_analysis(
                # The SAME boundary the log digest used. One map across both
                # halves, so a host named in the alert and the same host in a
                # gathered event are one token and not two machines.
                boundary=log_boundary,
                alert_body=alert_body,
                title=title or _fallback_title(alert_body),
                context=context,
                purpose=ai_purpose,
                model=ai_model,
                schema_version=ALERT_REPORT_SCHEMA_VERSION,
                findings_digest=build_analysis_digest(
                    indicator_summary,
                    event_reports,
                    {"overall_verdict": _provisional_verdict(reports, event_reports)},
                ),
                log_context_digest=log_digest,
                detection_history_digest=detection_history_digest,
                analysis_loop_digest=analysis_loop_digest,
            )
            if isinstance(ai_report, dict):
                # What was sent, recorded next to what came back.
                ai_report["log_selection"] = log_selection
                # Including whether the base rate reached the model at all.
                # `sent` is the distinction that matters: a history of 0 runs
                # and a history nobody looked up both produce no block, and
                # storing only the counts would make those two the same bytes.
                ai_report["detection_history"] = {
                    **detection_history,
                    "sent": bool(detection_history_digest),
                    "looked_up": bool(detection_rule_id or detection_name),
                }
                # Detokenise once, here. The model reasoned over placeholders
                # and will have cited them; the analyst reads names. This is
                # the only place in this path where a token becomes a value,
                # which is what makes "the model never saw it" checkable
                # rather than a claim about intentions.
                #
                # Inert whenever nothing was tokenised: `restore` walks the
                # map, and an empty map replaces nothing.
                ai_report = _restore_identifiers(ai_report, log_boundary)
        except Exception as exc:  # run_alert_body_ai_analysis traps its own errors
            logger.exception("Alert-body AI analysis crashed: %s", exc)
            ai_report = {
                "schema_version": ALERT_REPORT_SCHEMA_VERSION,
                "report_type": "ai_assistant",
                "status": "failed",
                "error": f"{type(exc).__name__}: {exc}",
            }

    # The detection arrived with its own ATT&CK mapping — the rule author's
    # hypothesis, decided before anything was investigated. Now that the
    # behaviour is scored and the collectors have reported, say which parts of
    # it the evidence supports. Runs after both so it can read either.
    attack_assessment = _assess_attack_safely(
        alert_body,
        event_reports,
        reports,
        run_ai=run_ai,
        ai_model=ai_model,
        findings_digest=indicator_summary,
    )

    # Indicators this run reached a real conclusion about go on the watchlist,
    # so a verdict that changes later is noticed rather than going stale in a
    # report somebody already acted on.
    enrolled = enrol_watchlist_indicators(reports, run_id=run_id)

    completed = datetime.now(timezone.utc)
    payload: dict[str, Any] = {
        "schema_version": ALERT_REPORT_SCHEMA_VERSION,
        "source": "alert_body",
        "run_id": run_id,
        "context": (context or "").strip() or None,
        "started_at": started.isoformat(),
        "completed_at": completed.isoformat(),
        "duration_ms": int((time.perf_counter() - t_start) * 1000),
        "extraction": {
            "counts": extraction["counts"],
            "total": extraction["total"],
            "investigable_total": extraction["investigable_total"],
            "excluded_total": excluded_total,
            "truncated": extraction["truncated"],
            "dropped": extraction["truncated_count"],
            "characters": extraction["characters"],
            "max_indicators": max_indicators,
        },
        "exclusions": {
            "applied": excluded_total,
            "list_size": len(exclusion_matcher),
        },
        "watchlist": {
            "auto_enrolled": enrolled,
            "enabled": settings.alert_watchlist_autoenrol,
        },
        "prior_investigations": {
            "checked": bool(indicators),
            "reuse_enabled": reuse,
            "max_age_days": max_age_days,
            "matched": len(history),
        },
        "spawned_investigations": {
            "enabled": (
                settings.alert_spawn_investigations
                if spawn_investigations is None
                else bool(spawn_investigations)
            ),
            "observable_types": sorted(spawn_types()),
            "wait_seconds": int(settings.alert_investigation_wait_seconds),
        },
        "ai_report": ai_report,
        # The loop's whole state, including the stages that did not run and
        # the tests that could not be answered. Stored even when it failed:
        # "the loop could not run" is a fact about this verdict, and a key
        # that disappears on failure is how a run comes to look as though it
        # was never attempted.
        "analysis_loop": analysis_loop,
        "indicator_summary": indicator_summary,
        # What the detection claimed under ATT&CK, checked against what the
        # behaviour signals actually showed. None when the alert claimed nothing
        # and the evidence supports nothing — an absent section rather than an
        # empty one implying an assessment was made.
        "attack_assessment": attack_assessment,
        "event_reports": event_reports,
        "indicator_reports": reports,
        # The exported contract: AI analysis of the whole alert first, then the
        # endpoint events it described, then one report per indicator.
        "reports": ([ai_report] if ai_report else []) + event_reports + reports,
    }
    payload["summary"] = summarize_indicator_reports(reports)
    _merge_event_summary(payload["summary"], event_reports)
    payload["summary"]["ai_analysis"] = (ai_report or {}).get("status") or "skipped"
    logger.info(
        "alert-body investigation %s — %d indicators, %d investigated "
        "(%d reused, %d spawned, %d still running), verdict=%s, %.1fs",
        investigation_ref,
        payload["summary"]["indicators_total"],
        payload["summary"]["indicators_investigated"],
        payload["summary"]["indicators_reused"],
        len(payload["summary"]["investigation_ids"]),
        payload["summary"]["indicators_investigating"],
        payload["summary"]["overall_verdict"],
        (time.perf_counter() - t_start),
    )
    return payload


def _provisional_verdict(
    reports: list[dict[str, Any]], event_reports: list[dict[str, Any]]
) -> str:
    """The run verdict as it stands before the AI reads it — context for the prompt."""
    summary = summarize_indicator_reports(reports)
    _merge_event_summary(summary, event_reports)
    return str(summary.get("overall_verdict") or "inconclusive")


def _merge_event_summary(summary: dict[str, Any], event_reports: list[dict[str, Any]]) -> None:
    """
    Fold endpoint-event verdicts into the run summary.

    An alert whose only content is a Sysmon event has no indicators at all, so the
    run verdict has to come from behaviour — otherwise a process deleting shadow
    copies would roll up as "inconclusive, nothing found".
    """
    summary["events_total"] = len(event_reports)
    if not event_reports:
        summary.setdefault("events_flagged", 0)
        return

    counts = summary.setdefault(
        "classification_counts", {"malicious": 0, "suspicious": 0, "benign": 0, "inconclusive": 0}
    )
    flagged = 0
    for report in event_reports:
        verdict = report.get("verdict") or {}
        classification = str(verdict.get("classification") or "inconclusive")
        if classification in counts:
            counts[classification] += 1
        if classification in ("malicious", "suspicious"):
            flagged += 1
        # Summary-payload key, not the column. This dict is serialised into
        # `result_summary` and into the outbound callback, so the name is a
        # wire contract; the column it lands in is `indicator_risk_score`.
        summary["highest_risk_score"] = max(
            int(summary.get("highest_risk_score") or 0), int(verdict.get("risk_score") or 0)
        )

    summary["events_flagged"] = flagged
    if counts.get("malicious"):
        summary["overall_verdict"] = "malicious"
    elif counts.get("suspicious"):
        summary["overall_verdict"] = "suspicious"
    elif counts.get("benign"):
        summary["overall_verdict"] = "benign"


def summarize_indicator_reports(reports: list[dict[str, Any]]) -> dict[str, Any]:
    """Roll per-indicator verdicts up into the run-level summary."""
    counts = {"malicious": 0, "suspicious": 0, "benign": 0, "inconclusive": 0}
    investigated = 0
    excluded = 0
    skipped = 0
    failed = 0
    reused = 0
    investigating = 0
    highest = 0
    investigation_ids: list[str] = []
    malicious_values: list[str] = []
    suspicious_values: list[str] = []

    for report in reports:
        if not isinstance(report, dict):
            continue
        status = str(report.get("status") or "")
        if status == "skipped":
            skipped += 1
            continue
        if status == "excluded":
            # Benign by policy, so it counts towards the verdict — but nothing
            # was investigated, and saying otherwise would overstate the run.
            excluded += 1
            counts["benign"] += 1
            continue
        if status == "failed":
            failed += 1
        if status == "reused":
            reused += 1
        if status == "investigating":
            investigating += 1
        investigated += 1
        verdict = report.get("verdict") or {}
        classification = str(verdict.get("classification") or "inconclusive")
        if classification in counts:
            counts[classification] += 1
        score = int(verdict.get("risk_score") or 0)
        highest = max(highest, score)
        investigation_id = str((report.get("investigation") or {}).get("investigation_id") or "")
        if investigation_id and investigation_id not in investigation_ids:
            investigation_ids.append(investigation_id)
        value = str((report.get("indicator") or {}).get("value") or "")
        if classification == "malicious" and value:
            malicious_values.append(value)
        elif classification == "suspicious" and value:
            suspicious_values.append(value)

    if counts["malicious"]:
        overall = "malicious"
    elif counts["suspicious"]:
        overall = "suspicious"
    elif counts["benign"]:
        overall = "benign"
    else:
        overall = "inconclusive"

    return {
        "indicators_total": len(reports),
        "indicators_investigated": investigated,
        "indicators_excluded": excluded,
        "indicators_skipped": skipped,
        "indicators_failed": failed,
        "indicators_reused": reused,
        "indicators_investigating": investigating,
        "investigation_ids": investigation_ids,
        "classification_counts": counts,
        "highest_risk_score": highest,
        "overall_verdict": overall,
        "malicious_indicators": malicious_values[:25],
        "suspicious_indicators": suspicious_values[:25],
    }


# ── Per-indicator investigation ───────────────────────────────────────────────


def _investigate_indicator(
    indicator: dict[str, Any],
    *,
    investigation_ref: str,
    requested_collectors: list[str] | None,
    run_ip_lookup: bool,
    include_raw_evidence: bool,
    persist_ip_lookup_history: bool,
    timeout: int,
    is_cancelled: Callable[[], bool] | None,
    context: str | None = None,
    spawn_investigations: bool | None = None,
    investigation_deadline: float | None = None,
    tenant_id: str | None = None,
) -> dict[str, Any]:
    if is_cancelled and is_cancelled():
        return _skipped_report(indicator, reason="run_cancelled")

    started = datetime.now(timezone.utc)
    t_start = time.perf_counter()
    value = str(indicator.get("value") or "")
    observable_type = OBSERVABLE_TYPE_BY_INDICATOR[str(indicator.get("type"))]

    # Domains and URLs get the real pipeline, not a handful of inline collectors.
    if should_spawn(observable_type, enabled=spawn_investigations):
        return _investigate_via_full_investigation(
            indicator,
            observable_type=observable_type,
            value=value,
            context=context,
            started=started,
            t_start=t_start,
            deadline=investigation_deadline,
            include_raw_evidence=include_raw_evidence,
            is_cancelled=is_cancelled,
            tenant_id=tenant_id,
        )

    collectors = resolve_collectors(observable_type, requested_collectors)

    evidence: dict[str, Any] = {}
    runs: list[dict[str, Any]] = []
    errors: list[str] = []

    if collectors:
        workers = min(MAX_PARALLEL_COLLECTORS, len(collectors))
        with ThreadPoolExecutor(max_workers=workers, thread_name_prefix="alert-collector") as pool:
            futures = {
                pool.submit(
                    _run_collector,
                    name,
                    value=value,
                    observable_type=observable_type,
                    investigation_ref=investigation_ref,
                    timeout=timeout,
                    tenant_id=tenant_id,
                ): name
                for name in collectors
            }
            for future, name in futures.items():
                collector_evidence, run_meta = future.result()
                if collector_evidence is not None:
                    evidence[name] = collector_evidence
                runs.append(run_meta)
                if run_meta.get("error"):
                    errors.append(f"{name}: {run_meta['error']}")

    runs.sort(key=lambda item: str(item.get("collector") or ""))

    ip_lookup: dict[str, Any] | None = None
    if observable_type == "ip" and run_ip_lookup:
        try:
            ip_lookup = (
                lookup_ip_with_history(value, timeout=timeout)
                if persist_ip_lookup_history
                else perform_ip_lookup(value, timeout=timeout)
            )
        except Exception as exc:
            errors.append(f"ip_lookup: {type(exc).__name__}: {exc}")
            ip_lookup = {"ip": value, "errors": [f"{type(exc).__name__}: {exc}"]}

    completed = datetime.now(timezone.utc)
    verdict = assess_indicator(evidence, ip_lookup=ip_lookup)
    all_failed = bool(runs) and all(run.get("status") == "failed" for run in runs)

    findings = build_indicator_findings(evidence, ip_lookup=ip_lookup)
    report: dict[str, Any] = {
        "schema_version": ALERT_REPORT_SCHEMA_VERSION,
        "report_type": "indicator",
        "indicator": _indicator_descriptor(indicator, observable_type),
        "status": "failed" if (all_failed and not ip_lookup) else "completed",
        "verdict": verdict,
        # What was actually found — sources that saw nothing contribute nothing.
        "findings": findings,
        "sources_checked": collectors + (["ip_lookup"] if ip_lookup else []),
        "collector_runs": runs,
        "errors": errors,
        "started_at": started.isoformat(),
        "completed_at": completed.isoformat(),
        "duration_ms": int((time.perf_counter() - t_start) * 1000),
    }
    if include_raw_evidence:
        report["evidence"] = evidence
        report["ip_lookup"] = ip_lookup
    return report


def _investigate_via_full_investigation(
    indicator: dict[str, Any],
    *,
    observable_type: str,
    value: str,
    context: str | None,
    started: datetime,
    t_start: float,
    deadline: float | None,
    include_raw_evidence: bool,
    is_cancelled: Callable[[], bool] | None,
    tenant_id: str | None = None,
) -> dict[str, Any]:
    """Create a full investigation for this indicator, wait for it, report it."""
    descriptor = _indicator_descriptor(indicator, observable_type)
    investigation_id = spawn_investigation(
        value, observable_type, context=context, tenant_id=tenant_id
    )
    if not investigation_id:
        return _failed_report(indicator, error=f"Could not start an investigation for {value}")

    wait_for_investigation(
        investigation_id,
        deadline=deadline if deadline is not None else time.monotonic(),
        is_cancelled=is_cancelled,
    )
    outcome = load_outcomes_sync([investigation_id]).get(investigation_id)

    return build_investigation_report(
        schema_version=ALERT_REPORT_SCHEMA_VERSION,
        indicator=descriptor,
        observable_type=observable_type,
        investigation_id=investigation_id,
        outcome=outcome,
        started_at=started.isoformat(),
        include_raw_evidence=include_raw_evidence,
        duration_ms=int((time.perf_counter() - t_start) * 1000),
    )


def _run_collector(
    name: str,
    *,
    value: str,
    observable_type: str,
    investigation_ref: str,
    timeout: int,
    tenant_id: str | None = None,
) -> tuple[dict[str, Any] | None, dict[str, Any]]:
    collector_cls = get_collector(name)
    if not collector_cls:
        return None, {"collector": name, "status": "skipped", "error": "Unknown collector", "duration_ms": 0}

    # Per-tenant integrations resolve their credential from this, so without
    # it Falcon verifies green on the integrations page and contributes
    # nothing to any verdict. A blank or whitespace tenant is *absent*, not a
    # tenant named "": the key is omitted rather than set, so the collector
    # records "no tenant" instead of failing a lookup for a tenant nobody
    # owns. Absence and a value must not share a representation.
    external_context: dict[str, Any] | None = None
    if tenant_id is not None and str(tenant_id).strip():
        external_context = {"tenant_id": str(tenant_id).strip()}

    try:
        collector = collector_cls(
            domain=value,
            investigation_id=investigation_ref,
            observable_type=observable_type,
            timeout=timeout,
            external_context=external_context,
        )
        collected, meta, _artifacts = collector.run()
        payload = collected.model_dump(mode="json") if hasattr(collected, "model_dump") else {}
        payload.pop("meta", None)
        return payload, {
            "collector": name,
            "status": getattr(meta.status, "value", str(meta.status)),
            "duration_ms": meta.duration_ms or 0,
            "error": meta.error,
        }
    except Exception as exc:
        logger.warning("Alert-body collector %s failed for %s: %s", name, value, exc)
        return None, {
            "collector": name,
            "status": "failed",
            "duration_ms": 0,
            "error": f"{type(exc).__name__}: {exc}",
        }


def _fallback_title(alert_body: str) -> str:
    first_line = next((line.strip() for line in str(alert_body or "").splitlines() if line.strip()), "")
    return (first_line or "Alert body")[:255]


def _indicator_descriptor(indicator: dict[str, Any], observable_type: str | None = None) -> dict[str, Any]:
    descriptor = {
        "value": indicator.get("value"),
        "type": indicator.get("type"),
        "observable_type": observable_type,
        "occurrences": indicator.get("occurrences", 1),
        "defanged_in_source": bool(indicator.get("defanged_in_source")),
        "matched_text": indicator.get("matched_text"),
    }
    for optional in ("host", "hostnames", "hash_type", "ip_version", "derived_from", "prior_investigation"):
        if indicator.get(optional) is not None:
            descriptor[optional] = indicator[optional]
    return descriptor


# Investigation.confidence is a label; the alert verdict carries a number.
_CONFIDENCE_SCORE = {"high": 0.9, "medium": 0.75, "low": 0.5}
_SEVERITY_BY_CLASSIFICATION = {"malicious": "high", "suspicious": "medium", "benign": "info"}


def _reused_report(
    indicator: dict[str, Any],
    observable_type: str,
    prior: dict[str, Any],
) -> dict[str, Any]:
    """Report built from an existing investigation of the same indicator."""
    now = datetime.now(timezone.utc).isoformat()
    classification = str(prior.get("classification") or "inconclusive")
    risk_score = int(prior.get("risk_score") or 0)
    confidence = _CONFIDENCE_SCORE.get(str(prior.get("confidence") or "").lower(), 0.6)
    age = prior.get("age_days")
    when = f"{float(age):.1f} day(s) ago" if age is not None else "previously"
    reason = (
        f"Already investigated {when}: {classification}"
        f"{f' (risk {risk_score})' if risk_score else ''}"
        f" — investigation {prior.get('investigation_id')}"
    )
    return {
        "schema_version": ALERT_REPORT_SCHEMA_VERSION,
        "report_type": "indicator",
        "indicator": _indicator_descriptor(indicator, observable_type),
        "status": "reused",
        "prior_investigation": prior,
        "verdict": _verdict(
            classification,
            risk_score,
            confidence,
            [reason],
            sources=["prior_investigation"],
        ),
        "findings": [
            {
                "source": "Prior investigation",
                "collector": "prior_investigation",
                "type": "threat_intel",
                "severity": _SEVERITY_BY_CLASSIFICATION.get(classification, "info"),
                "summary": reason,
                "data": prior,
            }
        ],
        "sources_checked": ["prior_investigation"],
        "collector_runs": [],
        "errors": [],
        "started_at": now,
        "completed_at": now,
        "duration_ms": 0,
    }


def _assess_attack_safely(
    alert_body: str,
    event_reports: list[dict[str, Any]],
    indicator_reports: list[dict[str, Any]],
    *,
    run_ai: bool,
    ai_model: str | None,
    findings_digest: Any,
) -> dict[str, Any] | None:
    """
    ATT&CK assessment, including the constrained AI pass when AI is enabled.

    Wrapped whole: an assessment is commentary on a run, never the run itself,
    so any failure here costs the commentary and nothing else.
    """
    try:
        proposals: list[dict[str, Any]] = []
        if run_ai and get_settings().alert_attack_ai_enabled:
            deterministic = assess_attack(alert_body, event_reports, indicator_reports=indicator_reports)
            established = [item["id"] for item in (deterministic or {}).get("additional_techniques", [])]
            established += [
                item["id"]
                for item in (deterministic or {}).get("techniques", [])
                if item.get("status") == "confirmed"
            ]
            proposals = propose_attack_techniques(
                alert_body=alert_body,
                findings_digest=json.dumps(findings_digest, default=str)[:8000],
                already_evidenced=established,
                model=ai_model,
            )
        return assess_attack(
            alert_body,
            event_reports,
            indicator_reports=indicator_reports,
            ai_proposals=proposals,
        )
    except Exception as exc:
        logger.warning("ATT&CK assessment failed: %s", exc)
        return None


def _excluded_report(indicator: dict[str, Any], observable_type: str) -> dict[str, Any]:
    """
    Report for an indicator the exclusion list answered.

    Benign, because that is what the exclusion asserts — but never silent: the
    entry that decided it, and who added it, are on the report, so a wrong
    verdict leads straight back to the row that caused it.
    """
    now = datetime.now(timezone.utc).isoformat()
    exclusion = indicator.get("exclusion") or {}
    matched = exclusion.get("matched") or indicator.get("value")
    note = str(exclusion.get("reason") or "").strip()
    reason = f"On the exclusion list as {matched} — treated as benign without collection"
    if note:
        reason = f"{reason}: {note}"
    return {
        "schema_version": ALERT_REPORT_SCHEMA_VERSION,
        "report_type": "indicator",
        "indicator": _indicator_descriptor(indicator, observable_type),
        "status": "excluded",
        "exclusion": exclusion,
        "verdict": _verdict("benign", 0, 1.0, [reason], sources=["exclusion"]),
        "findings": [
            {
                "source": "Exclusion list",
                "collector": "exclusion",
                "type": "policy",
                "severity": "info",
                "summary": reason,
                "data": exclusion,
            }
        ],
        "sources_checked": ["exclusion"],
        "collector_runs": [],
        "errors": [],
        "started_at": now,
        "completed_at": now,
        "duration_ms": 0,
    }


def _skipped_report(indicator: dict[str, Any], *, reason: str) -> dict[str, Any]:
    now = datetime.now(timezone.utc).isoformat()
    return {
        "schema_version": ALERT_REPORT_SCHEMA_VERSION,
        "report_type": "indicator",
        "indicator": _indicator_descriptor(
            indicator, OBSERVABLE_TYPE_BY_INDICATOR.get(str(indicator.get("type")))
        ),
        "status": "skipped",
        "skip_reason": reason,
        "verdict": _verdict("not_investigated", 0, 0.0, []),
        "findings": [],
        "sources_checked": [],
        "collector_runs": [],
        "errors": [],
        "started_at": now,
        "completed_at": now,
        "duration_ms": 0,
    }


def _failed_report(indicator: dict[str, Any], *, error: str) -> dict[str, Any]:
    report = _skipped_report(indicator, reason="investigation_error")
    report["status"] = "failed"
    report["errors"] = [error]
    report["verdict"] = _verdict("inconclusive", 0, 0.0, [])
    return report


# ── Deterministic verdict ─────────────────────────────────────────────────────


def assess_indicator(
    evidence: dict[str, Any],
    *,
    ip_lookup: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """
    Derive a deterministic verdict for one indicator from its collector evidence.

    No AI involved: alert-body triage must be fast, repeatable and explainable,
    so the score is the strongest reputation signal any collector returned.
    """
    signals: list[tuple[int, str, str]] = []  # (score, source, reason)

    # Thresholds mirror app.services.decision_engine so an indicator triaged from
    # an alert body lands on the same verdict as a full investigation would.
    vt = evidence.get("vt") if isinstance(evidence.get("vt"), dict) else {}
    if vt:
        malicious = int(vt.get("malicious_count") or 0)
        suspicious = int(vt.get("suspicious_count") or 0)
        if malicious >= 5:
            signals.append((min(95, 85 + malicious), "vt", f"VirusTotal: {malicious} engine(s) flag this as malicious"))
        elif malicious >= 2:
            signals.append((60, "vt", f"VirusTotal: {malicious} engine(s) flag this as malicious"))
        elif malicious == 1:
            signals.append((45, "vt", "VirusTotal: 1 engine flags this as malicious"))
        elif suspicious >= 5:
            signals.append((55, "vt", f"VirusTotal: {suspicious} engine(s) flag this as suspicious"))
        elif suspicious > 0:
            signals.append((35, "vt", f"VirusTotal: {suspicious} engine(s) flag this as suspicious"))
        elif int(vt.get("total_vendors") or 0) > 0:
            signals.append((5, "vt", "VirusTotal: no engine detections"))

    feeds = evidence.get("threat_feeds") if isinstance(evidence.get("threat_feeds"), dict) else {}
    if feeds:
        phishtank = feeds.get("phishtank") or {}
        if isinstance(phishtank, dict) and phishtank.get("in_database"):
            if phishtank.get("verified"):
                signals.append((90, "threat_feeds", "PhishTank: verified phishing listing"))
            else:
                # Unverified PhishTank entries are frequently stale submissions.
                signals.append((30, "threat_feeds", "PhishTank: unverified listing (needs manual confirmation)"))
        if feeds.get("openphish_listed"):
            signals.append((90, "threat_feeds", "OpenPhish: listed as a phishing URL"))
        gsb = feeds.get("google_safe_browsing") or {}
        if isinstance(gsb, dict) and gsb.get("listed"):
            threat_types = ", ".join(gsb.get("threat_types") or []) or "listed"
            signals.append((85, "threat_feeds", f"Google Safe Browsing: {threat_types}"))
        threatfox = feeds.get("threatfox_matches") or []
        if threatfox:
            malware = ", ".join(
                sorted({str(row.get("malware")) for row in threatfox if isinstance(row, dict) and row.get("malware")})
            )
            signals.append((
                90,
                "threat_feeds",
                f"ThreatFox: {len(threatfox)} match(es){f' — {malware}' if malware else ''}",
            ))
        abuse = feeds.get("abuseipdb") or {}
        if isinstance(abuse, dict) and abuse.get("abuse_confidence_score") is not None:
            signals.extend(_abuse_signals(int(abuse.get("abuse_confidence_score") or 0), int(abuse.get("total_reports") or 0), "threat_feeds"))
        otx = feeds.get("otx") or {}
        pulse_count = int((otx or {}).get("pulse_count") or 0) if isinstance(otx, dict) else 0
        if pulse_count > 0:
            # OTX pulses are noisy on their own — only a cluster of them is a lead.
            signals.append((
                40 if pulse_count >= 3 else 30,
                "threat_feeds",
                f"AlienVault OTX: {pulse_count} pulse(s) reference this indicator",
            ))

    urlscan = evidence.get("urlscan") if isinstance(evidence.get("urlscan"), dict) else {}
    if urlscan:
        verdict = str(urlscan.get("verdict") or "").lower()
        if verdict == "malicious":
            signals.append((80, "urlscan", "URLScan verdict: malicious"))
        elif verdict == "suspicious":
            signals.append((50, "urlscan", "URLScan verdict: suspicious"))

    opencti = evidence.get("opencti") if isinstance(evidence.get("opencti"), dict) else {}
    if opencti and opencti.get("found"):
        score = int(opencti.get("score") or 0)
        indicators = opencti.get("indicators") or []
        if is_hygiene_match(opencti):
            # OpenCTI matched this against a known-good warning list. Its score
            # was the highest signal on the alert and decided the verdict, which
            # is how Google DNS and the SHA-1 of an empty file were reported as
            # malicious at 80. Contributing nothing leaves the decision to the
            # collectors with actual evidence. See opencti_hygiene.
            pass
        elif score >= 70 or indicators:
            signals.append((max(65, min(90, score)), "opencti", f"OpenCTI knows this observable (score {score})"))
        else:
            signals.append((40, "opencti", f"OpenCTI knows this observable (score {score})"))

    anyrun = evidence.get("hybrid_analysis") if isinstance(evidence.get("hybrid_analysis"), dict) else {}
    for item in (anyrun.get("items") or []) if anyrun else []:
        if not isinstance(item, dict):
            continue
        verdict = str(item.get("verdict") or "").lower()
        if verdict == "malicious":
            signals.append((85, "hybrid_analysis", "AnyRun: malicious verdict"))
        elif verdict == "suspicious":
            signals.append((50, "hybrid_analysis", "AnyRun: suspicious verdict"))

    intel = evidence.get("intel") if isinstance(evidence.get("intel"), dict) else {}
    if intel and intel.get("blocklist_hits"):
        signals.append((60, "intel", f"Blocklist hits: {len(intel['blocklist_hits'])}"))

    osint = evidence.get("brave_osint") if isinstance(evidence.get("brave_osint"), dict) else {}
    if osint and str(osint.get("risk_level") or "").lower() == "high":
        signals.append((45, "brave_osint", "Public OSINT reports flag this indicator"))

    whois = evidence.get("whois") if isinstance(evidence.get("whois"), dict) else {}
    if whois and whois.get("domain_age_days") is not None:
        age = int(whois["domain_age_days"])
        if 0 <= age <= 30:
            signals.append((45, "whois", f"Domain registered {age} day(s) ago"))

    if ip_lookup:
        abuse = ip_lookup.get("abuseipdb") or {}
        if isinstance(abuse, dict) and abuse.get("abuse_confidence_score") is not None:
            signals.extend(
                _abuse_signals(
                    int(abuse.get("abuse_confidence_score") or 0),
                    int(abuse.get("total_reports") or 0),
                    "ip_lookup",
                )
            )
        threatfox = ip_lookup.get("threatfox") or []
        if threatfox:
            signals.append((80, "ip_lookup", f"IP Lookup / ThreatFox: {len(threatfox)} match(es)"))

    if not signals:
        return _verdict("inconclusive", 0, 0.0, ["No collector returned a reputation signal for this indicator."])

    risk_score = max(score for score, _source, _reason in signals)
    contributing = sorted({source for score, source, _reason in signals if score >= _SUSPICIOUS_THRESHOLD})
    reasons = [reason for score, _source, reason in sorted(signals, key=lambda item: -item[0])][:8]

    if risk_score >= _MALICIOUS_THRESHOLD:
        classification = "malicious"
    elif risk_score >= _SUSPICIOUS_THRESHOLD:
        classification = "suspicious"
    else:
        classification = "benign"

    sources_with_data = sorted({source for _score, source, _reason in signals})
    confidence = round(min(0.95, 0.45 + 0.15 * len(contributing or sources_with_data)), 2)

    return _verdict(classification, risk_score, confidence, reasons, sources=sources_with_data)


def _abuse_signals(score: int, reports: int, source: str) -> list[tuple[int, str, str]]:
    label = f"AbuseIPDB confidence {score}% ({reports} report(s))"
    if score >= 50:
        return [(min(90, 60 + score // 4), source, label)]
    if score >= 25:
        return [(50, source, label)]
    if score > 0:
        return [(20, source, label)]
    return [(5, source, "AbuseIPDB: no abuse reports")]


def _verdict(
    classification: str,
    risk_score: int,
    confidence: float,
    reasons: list[str],
    *,
    sources: list[str] | None = None,
) -> dict[str, Any]:
    return {
        "classification": classification,
        "risk_score": risk_score,
        "confidence": confidence,
        "reasons": reasons,
        "sources": sources or [],
    }


def _restore_identifiers(node: Any, boundary: Any) -> Any:
    """Tokens back to real names, over every string in the model's answer.

    Every string, not a named list of fields: the model decides where it
    mentions a host, and a field list here would be the ninth hand-maintained
    registry in this codebase. `restore` is a plain substitution of this map's
    own tokens, so a string containing none comes back identical.
    """
    if isinstance(node, dict):
        return {k: _restore_identifiers(v, boundary) for k, v in node.items()}
    if isinstance(node, (list, tuple)):
        return [_restore_identifiers(v, boundary) for v in node]
    if isinstance(node, str):
        return boundary.restore(node)
    return node


def _build_log_digest(
    log_context: dict | None, alert_body: str, alert_fields: dict | None,
    indicators: list[dict] | None = None,
    *,
    boundary: Any,
) -> tuple[str, dict]:
    """Select and format the SIEM events the model will read.

    Never raises: log enrichment is additional evidence, and an alert must be
    analysed whether or not it could be gathered.

    `boundary` is required and has no default, so a caller cannot reach the
    model with untokenised events by omission. If it cannot be applied, the
    digest is empty and the status says which — `boundary_unavailable`, not
    `failed` and certainly not a clean `nothing_selected`. A skip that reads
    as a result is the defect this platform has now fixed in three places.
    """
    if not isinstance(log_context, dict):
        return "", {"status": "absent"}
    records = log_context.get("logs") or []
    if not records:
        return "", {
            "status": log_context.get("status") or "empty",
            "reason": log_context.get("reason"),
            "events_found": 0,
        }

    # Imported before the `try`, so `BoundaryUnavailable` can be caught by
    # name below. Inside it, the except clause would reference a module the
    # failing statement may not have bound.
    from app.services import alert_log_prompt

    try:
        from datetime import timezone

        from app.services.alert_log_selection import pivots_from_alert

        alert_time = log_context.get("alert_time")
        if isinstance(alert_time, str):
            alert_time = datetime.fromisoformat(alert_time.replace("Z", "+00:00"))
        if alert_time is None:
            return "", {"status": "no_alert_time", "events_found": len(records)}
        if alert_time.tzinfo is None:
            alert_time = alert_time.replace(tzinfo=timezone.utc)

        settings = get_settings()
        pivots = pivots_from_alert(
            entity_host=log_context.get("entity_host"),
            entity_user=log_context.get("entity_user"),
            alert_body=alert_body,
            alert_fields=alert_fields,
            indicators=indicators or [],
        )
        pinned = list(log_context.get("pinned_keys") or ())
        extra_fields = list(log_context.get("extra_fields") or ())
        log_filters = [f for f in (log_context.get("log_filters") or ()) if isinstance(f, dict)]
        autosend = bool(getattr(settings, "alert_log_ai_autosend", False))

        digest, selection, redactions = alert_log_prompt.build(
            records,
            boundary=boundary,
            pivots=pivots,
            alert_time=alert_time,
            window_seconds=float(settings.alert_log_window_minutes) * 60.0,
            budget_tokens=int(settings.alert_log_ai_budget_tokens),
            pinned_keys=pinned,
            extra_fields=extra_fields,
            analyst_filters=log_filters,
            window_complete=bool((log_context.get("window") or {}).get("complete", True)),
            # Two different incompletenesses, and the digest says which.
            # `window_complete` is about TIME — a live alert whose window has
            # not finished. `retrieval_truncated` is about COUNT — the read
            # hit `alert_log_max_hits` and the window holds more. A run can be
            # either, both or neither, and this one was count-truncated while
            # time-complete, which is why one flag could not have covered it.
            retrieval_truncated=bool(log_context.get("truncated")),
            # **On** by default since 2026-12-18. The old comment here said
            # "off by default… an analyst choosing costs nothing and aims
            # better than a ranking does", and the second half was true only
            # because the first half made it moot: across 2,217 runs holding a
            # log selection, 4 sent an event and 1,974 stayed `advisory_only`.
            # The ranking ran, the log view marked events "relevant", and the
            # verdict was written with no log line in the prompt. The ~16%
            # input-token cost is real and is the price of the model seeing the
            # evidence the platform already retrieved.
            only_pinned=not autosend,
        )
        summary = selection.summary()
        summary["autosend"] = autosend
        # Two different lists, because they answer different questions. What
        # the ranking considers worth reading is advice; what actually went to
        # the provider is a fact, and conflating them is how an analyst comes
        # to believe the model saw something it did not.
        summary["relevant_refs"] = list(summary.get("relevant_refs") or [])
        summary["sent_refs"] = list(summary.get("selected_refs") or []) if digest else []
        summary["status"] = (
            "selected" if digest
            else ("advisory_only" if summary["relevant_refs"] else "nothing_selected")
        )
        summary["secrets_redacted"] = redactions
        # The fields that actually reached the provider, not the ones that were
        # asked for. An analyst adds `logonId` as a column, pins three events,
        # and is entitled to know whether the model saw it — a field no selected
        # event carries is dropped from the projection to save tokens, so asked
        # and sent are genuinely different lists.
        summary["extra_fields_requested"] = list(extra_fields)
        summary["extra_fields_sent"] = sorted(
            {
                name
                for entry in (selection.selected or [])
                for name in (entry.get("extra") or {})
            }
        ) if digest else []
        summary["log_filters"] = [
            {"field": str(f.get("field")), "value": str(f.get("value"))}
            for f in log_filters
            if f.get("field") and f.get("value")
        ]
        summary["digest_tokens"] = alert_log_prompt.measure(digest) if digest else 0
        # What the boundary actually replaced, so an auditor can tell a block
        # with no identifiers from a block nobody tokenised. The counts, never
        # the values — the map is the one thing that must not travel with the
        # thing it decodes.
        summary["identifiers_tokenised"] = _token_counts(boundary)
        return digest, summary
    except alert_log_prompt.BoundaryUnavailable as exc:
        # Fail closed, and say so. Distinct from `failed`, because this is not
        # an enrichment that went wrong — it is a payload we declined to send.
        logger.warning("Log digest withheld, identifiers could not be tokenised: %s", exc)
        return "", {
            "status": "boundary_unavailable",
            "reason": str(exc),
            "events_found": len(records),
        }
    except Exception as exc:  # noqa: BLE001
        logger.warning("Log context could not be prepared for the analyst: %s", exc)
        return "", {"status": "failed", "error": f"{type(exc).__name__}: {exc}"}


def _token_counts(boundary: Any) -> dict[str, int]:
    """How many distinct entities were replaced, by class. Never the values."""
    counts: dict[str, int] = {}
    for token in getattr(boundary, "token_map", {}) or {}:
        kind = token.strip("[]").split("_", 1)[0]
        counts[kind] = counts.get(kind, 0) + 1
    return counts


# ── inputs for the analysis loop ─────────────────────────────────────────────
#
# Small and deterministic on purpose. The loop takes plain data rather than
# this module's internals so it stays testable without the pipeline, and these
# three are the whole adapter between them.


def _loop_window_anchor(
    alert_body: str, *, event_time: "datetime | None", log_context: dict | None
) -> "datetime | None":
    """Where the loop's SIEM tests centre their window.

    Two rules in one place, because they were two lines in a call nobody could
    test without reading the source:

    1. **The run column first, the log context second.** The column is written
       at ingest; the context resolves a time only when collection succeeded.
    2. **Then anchored on the stamp the store is indexed by** — the manager's,
       not the host's. The loop searches a 120-minute window, so a host two
       hours out put all five of its tests somewhere the alert never was and
       returned five confident zeros. One function with the log window, not a
       second rule that drifts from it. See
       `alert_field_service.search_anchor_of`.

    `None` stays `None`: the loop refuses to search rather than defaulting to
    now, and that refusal is what lets any zero from it mean anything.
    """
    from app.services.alert_field_service import search_anchor_of

    host_time = event_time or _loop_alert_time(log_context)
    return search_anchor_of(alert_body or "", event_time=host_time).at or host_time


def _loop_alert_time(log_context: dict | None) -> "datetime | None":
    """When the alert fired, for the loop's test window.

    Read from the log context because that is where the pipeline has already
    parsed it; `None` is a legitimate answer and the loop falls back to now,
    recording nothing it cannot support.
    """
    raw = (log_context or {}).get("alert_time")
    if isinstance(raw, datetime):
        return raw
    if isinstance(raw, str) and raw.strip():
        try:
            return datetime.fromisoformat(raw.replace("Z", "+00:00"))
        except ValueError:
            return None
    return None


def _loop_enrichment_summary(reports: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """What the collectors already established, as the loop's evidence rows.

    Only indicators that actually carry a classification. An indicator nobody
    could look up is not evidence of anything and must not become an `E` ref
    the verdict can cite.
    """
    out: list[dict[str, Any]] = []
    for report in reports or []:
        if not isinstance(report, dict):
            continue
        indicator = report.get("indicator") or {}
        verdict = report.get("verdict") or {}
        classification = str(verdict.get("classification") or "").strip()
        value = str(indicator.get("value") or "").strip()
        if not value or not classification:
            continue
        out.append({
            "kind": "indicator",
            "subject": f"{indicator.get('type') or 'indicator'} {value}",
            "summary": f"{classification}"
            + (f" — {verdict.get('summary')}" if verdict.get("summary") else ""),
        })
    return out[:20]


def _loop_playbook_questions(alert_fields: dict[str, Any] | None) -> list[str]:
    """The questions this alert's playbook row asks, in words.

    Read from `context_gathering.playbook` rather than written here, so a
    template added to a row reaches the loop with no second list to maintain —
    the silent-registry shape this codebase has eleven instances of. A
    template's `purpose` is already the question in words, which is why it
    exists.

    Three different empties, all legitimate and none an error: an alert with
    no `event_id` (47% of runs), a class with no playbook row, and a row whose
    templates are all filtered out. The loop's stage records `empty` and the
    page shows the stage rather than hiding it.
    """
    try:
        from app.services.context_gathering import playbook as pb

        event_class = pb.event_class_of(alert_fields or {})
        if not event_class:
            return []
        row = pb.PLAYBOOK.get(event_class)
        if not row:
            return []
        names = row if isinstance(row, (list, tuple)) else getattr(row, "templates", ())
        return [
            pb.TEMPLATES[name].purpose
            for name in names
            if isinstance(name, str) and name in pb.TEMPLATES
        ]
    except Exception as exc:  # noqa: BLE001
        logger.debug("No playbook questions available for the loop: %s", exc)
        return []


def _loop_mark(
    key: str,
    status: str,
    state: dict[str, Any] | None,
    emit: Callable[[dict[str, Any]], None] | None,
    *,
    detail: str | None = None,
) -> None:
    """Move a preflight stage of the progress view. Never raises.

    A thin wrapper so the call sites in the pipeline read as one line and
    carry no import: the pipeline's job is the analysis, and a progress view
    must never be able to interrupt it.
    """
    try:
        from app.services import alert_analysis_loop as loop_service

        loop_service.mark_preflight(state, key, status, detail=detail, emit=emit)
    except Exception as exc:  # noqa: BLE001
        logger.debug("Progress mark %s failed: %s", key, exc)


def _loop_emit(
    state: dict[str, Any] | None,
    emit: Callable[[dict[str, Any]], None] | None,
) -> None:
    """Publish the progress state. Never raises, for the reason `_loop_mark` gives."""
    try:
        if state and emit is not None:
            emit(state)
    except Exception as exc:  # noqa: BLE001
        logger.debug("Progress emit failed: %s", exc)
