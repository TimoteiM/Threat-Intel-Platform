"""What this platform has already concluded about the detection that fired.

A report asked the analyst "was `CSFalconService.exe` expected to delete this
AMSI provider registration on this host?" — a question this platform had
already investigated 109 times for the same customer under the same rule.
Nothing put that in front of the model, so it handed the question back.

The gap was not the data. `detection_rule_id` has been written on every run
since migration 055, there is an index on `(detection_rule_id, created_at)`,
and `detection_quality_service` already counts verdicts per rule for the
detection-engineering page. What was missing is that count reaching the
analysis of a *new* alert from the same rule.

**This is a base rate and it is labelled as one.** A model handed a bare
"105 of 109 benign" will close the 110th on the strength of the first 109;
this codebase has already shot itself with a ranking score read as a verdict.
So the digest states the counts, states that they do not settle the current
alert, and names what would make this one different. The value runs the other
way too: those 109 runs are not uniform — four came back `suspicious` — and a
rule that has concluded suspicious before is one whose next alert deserves
more care, from the same number.

A proportion on its own is not informative here, because this platform calls
roughly 70% of everything benign. 96% benign only means something next to
that, so the digest carries the customer's own verdict mix over the same
window as the comparison. Measured over 90 days: benign 13,067, inconclusive
3,320, suspicious 2,349, malicious 662.

Scoped to the tenant, always. A base rate from another customer's estate is
not evidence about this one.
"""

from __future__ import annotations

import logging
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy import Select, func, select
from sqlalchemy.orm import Session

from app.db.session import sync_engine
from app.models.database import AlertBodyInvestigationRun

logger = logging.getLogger(__name__)

#: How far back to count. 90 days rather than the 7 that
#: `alert_prior_investigation_max_age_days` uses for indicator reuse: that
#: window exists to decide whether a *lookup result* is still fresh, and a
#: reputation can change in a week. How a detection behaves on this estate is
#: a property of the estate's software and configuration, which moves on a
#: scale of months. Measured: the AMSI alert of 2026-12-18 had its nearest
#: predecessor on 2026-11-26, so a 7-day window saw none of the 109.
DEFAULT_DAYS = 90

#: Below this there is no rate, only anecdote, and the digest says so instead
#: of quoting a proportion of two. Same threshold and same reason as
#: `detection_quality_service.MIN_ALERTS_TO_SCORE`. Measured over 90 days:
#: 116 of 171 rules clear it, covering 18,544 of 18,656 runs — so the
#: anecdote branch is the rare one.
MIN_RUNS_TO_QUOTE = 5

#: Never let this block crowd out the evidence. It is context for a
#: judgement, not the judgement.
MAX_LINES = 18


def _key_clause(rule_id: str | None, detection_name: str | None):
    """Which runs count as "the same detection as this one".

    Both columns where both exist, because neither is the grain on its own.
    Measured over 90 days: rule `60602` carries 14 distinct detection names,
    and the detection name "System Processes Execution from Untypical Paths"
    arrives under 13 distinct rule ids. Keying on the rule alone pools
    unrelated detections; keying on the name alone pools across rules that
    were tuned separately. For the AMSI case the two coincide and the pair
    selects exactly the 109 runs.

    Falls back to whichever column is populated. Keying on the rule alone
    would have gone silently empty for the 51 all-time runs that carry a name
    and no rule id — none of them in the last 90 days, so this fallback is
    nearly dead weight, but it costs one branch.
    """
    run = AlertBodyInvestigationRun
    if rule_id and detection_name:
        return (run.detection_rule_id == str(rule_id)) & (
            run.detection_name == str(detection_name)
        )
    if rule_id:
        return run.detection_rule_id == str(rule_id)
    if detection_name:
        return run.detection_name == str(detection_name)
    return None


def _verdict_statement(where, tenant_id: str | None, since: datetime, exclude_run_id) -> Select:
    run = AlertBodyInvestigationRun
    statement = (
        select(run.overall_verdict, func.count().label("runs"), func.max(run.created_at))
        .where(where)
        .where(run.created_at >= since)
        .group_by(run.overall_verdict)
    )
    if tenant_id:
        statement = statement.where(run.tenant_id == str(tenant_id))
    if exclude_run_id is not None:
        statement = statement.where(run.id != exclude_run_id)
    return statement


def _collect(db: Session, statement: Select) -> tuple[dict[str, int], datetime | None]:
    verdicts: dict[str, int] = {}
    last_seen: datetime | None = None
    for verdict, runs, seen in db.execute(statement).all():
        verdicts[str(verdict or "unclassified")] = int(runs or 0)
        if seen is not None and (last_seen is None or seen > last_seen):
            last_seen = seen
    return verdicts, last_seen


def counts_sync(
    *,
    rule_id: str | None,
    detection_name: str | None,
    tenant_id: str | None,
    exclude_run_id: Any = None,
    days: int = DEFAULT_DAYS,
) -> dict[str, Any]:
    """This detection's verdicts, and the customer's own mix to compare them to.

    Never raises. A failure here must not fail an investigation: this is
    context that makes a report better, not evidence the verdict rests on.

    No dedupe by `external_ref`. The 109 AMSI runs carry 109 distinct refs —
    the pairs that look like re-deliveries, 30 seconds apart, are separate
    alerts for separate registry events — and over 90 days the whole estate
    has 19,398 runs across 18,980 refs. Collapsing was measured first and was
    not needed; `cost_dashboard_service._duplicate_deliveries` holds the
    definition if that ever changes.
    """
    where = _key_clause(rule_id, detection_name)
    if where is None:
        return {}
    since = datetime.now(timezone.utc) - timedelta(days=int(days))
    try:
        with Session(sync_engine) as db:
            verdicts, last_seen = _collect(
                db, _verdict_statement(where, tenant_id, since, exclude_run_id)
            )
            baseline, _ = _collect(
                db, _verdict_statement(True, tenant_id, since, exclude_run_id)
            )
    except Exception as exc:  # noqa: BLE001
        logger.warning("Detection-history lookup failed: %s", exc)
        return {}

    if rule_id and detection_name:
        key = "rule_id+name"
    elif rule_id:
        key = "rule_id"
    else:
        key = "detection_name"
    return {
        "key": key,
        "key_value": " / ".join(part for part in (rule_id, detection_name) if part),
        "days": int(days),
        "runs": sum(verdicts.values()),
        "verdicts": verdicts,
        "last_seen": last_seen.isoformat() if last_seen else None,
        "tenant_scoped": bool(tenant_id),
        "baseline_runs": sum(baseline.values()),
        "baseline_verdicts": baseline,
    }


def _benign_share(verdicts: dict[str, int]) -> float | None:
    total = sum(verdicts.values())
    if not total:
        return None
    return round(100.0 * verdicts.get("benign", 0) / total, 1)


def digest(history: dict[str, Any]) -> str:
    """The block the model reads, or "" when there is nothing worth saying.

    Returns a string rather than writing into the findings digest, so the
    caller can record what was sent, and so an empty history produces no block
    at all instead of a heading explaining that there is no history.
    """
    runs = int((history or {}).get("runs") or 0)
    if runs <= 0:
        return ""

    verdicts = dict(history.get("verdicts") or {})
    baseline = dict(history.get("baseline_verdicts") or {})
    days = history.get("days") or DEFAULT_DAYS
    ordered = sorted(verdicts.items(), key=lambda kv: (-kv[1], kv[0]))
    breakdown = ", ".join(f"{count} {name}" for name, count in ordered)

    lines = [
        "=== THIS DETECTION'S OWN HISTORY ON THIS CUSTOMER'S ESTATE ===",
        f"(This platform's own completed investigations of the same detection, "
        f"this customer only, last {days} days. Excludes the alert you are "
        f"reading. Not deduplicated — each one is a separate alert.)",
        "",
        f"Investigated {runs} other time(s): {breakdown}.",
    ]
    if history.get("last_seen"):
        lines.append(f"Most recent: {history['last_seen']}.")

    mine = _benign_share(verdicts)
    theirs = _benign_share(baseline)
    if mine is not None and theirs is not None and history.get("baseline_runs"):
        lines += [
            "",
            f"For comparison, every detection on this customer's estate over the "
            f"same {days} days was {theirs}% benign across "
            f"{history['baseline_runs']} investigations; this detection is "
            f"{mine}% benign. A proportion only means something against that "
            f"number — most alerts here end up benign.",
        ]

    non_benign = {
        name: count
        for name, count in verdicts.items()
        if name in {"malicious", "suspicious"}
    }
    lines.append("")
    if runs < MIN_RUNS_TO_QUOTE:
        lines.append(
            "That is too few to be a rate. Treat it as a hint about what this "
            "detection tends to catch here, not as a proportion."
        )
    else:
        lines.append(
            "This is a BASE RATE. It is not a verdict on the alert you are "
            "reading and it is not evidence about this instance. Use it to say "
            "what is ordinary for this detection on this estate, then decide "
            "this alert on its own evidence."
        )
    if non_benign:
        worst = ", ".join(f"{count} {name}" for name, count in sorted(non_benign.items()))
        lines.append(
            f"This detection has NOT always been benign here: {worst}. Whatever "
            f"separated those from the rest is the thing to look for."
        )
    lines.append(
        "State what would make this occurrence different from the usual ones — "
        "a different process, a different account, a different path, a result "
        "the others did not have — and say whether this alert has it. If it "
        "does not, say so plainly and say that the history is why. If it does, "
        "that difference is the finding and the history does not cover it."
    )
    return "\n".join(lines[:MAX_LINES])
