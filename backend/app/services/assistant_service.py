from __future__ import annotations

import json
import asyncio
import logging
import re
from datetime import date, datetime, time, timedelta, timezone
from pathlib import PureWindowsPath
from typing import Any
from uuid import UUID

import anthropic
from sqlalchemy import func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import load_only, selectinload
from openai import AsyncOpenAI

from app.config import get_settings
from app.models.database import AssistantEntry, AssistantSession, Investigation
from app.services.provider_usage_metrics import record_provider_request
from app.services.assistant_prompt_service import (
    build_alert_analysis_prompt,
    build_incident_correlation_prompt,
    depth_for_purpose,
)
from app.services.assistant_sanitizer_service import sanitize_entries
from app.services import token_boundary
from app.services.token_boundary import protect_outbound
from app.services.ai_cost_service import record_from_response

logger = logging.getLogger(__name__)

PRIMARY_MODEL = "gpt-5.6-luna"
FALLBACK_MODEL = "claude-haiku-4-5-20251001"


# Who started the session. `manual` is someone pasting a log into the assistant;
# `from_investigation` is someone sending one there from an investigation. Both
# are an analyst using the tool, so both belong in its list.
#
# The two left out — `alert_body` and `correlated_case` — are other features
# calling the assistant to do their thinking. They are still stored, still
# opened by id, and still shown on the pages that made them; they are simply
# not what an analyst came here to find.
ANALYST_SOURCE_TYPES = ("manual", "from_investigation")


# The analyst-facing section appended to a finished report. A module-level
# constant and function because two consumers need to remove it, and a regex
# written twice is a regex that will eventually differ.
_RESOLVED_SECTION_RE = re.compile(
    r"\n*-{3,}\s*\n+##\s+Resolved Identifiers\b[\s\S]*$", re.IGNORECASE
)


def strip_resolved_identifiers(text: str) -> str:
    """Remove the token-to-value table from text bound for a model.

    The table exists so an analyst can read a redacted report. Sending it back
    to a provider hands over the key along with the ciphertext.
    """
    return _RESOLVED_SECTION_RE.sub("", str(text or "")).rstrip()


class AssistantService:
    def __init__(self, session: AsyncSession, settings=None):
        self.session = session
        self.settings = settings or get_settings()

    async def create_session(
        self,
        *,
        title: str | None,
        mode: str,
        source_type: str = "manual",
        linked_investigation_id: UUID | None = None,
    ) -> AssistantSession:
        normalized_title = title.strip() if title else ""
        if not normalized_title:
            normalized_title = (
                "Alert Analysis"
                if mode == "alert_analysis"
                else "Incident Correlation"
            )
        assistant_session = AssistantSession(
            title=normalized_title,
            mode=mode,
            source_type=source_type,
            linked_investigation_id=linked_investigation_id,
        )
        self.session.add(assistant_session)
        await self.session.flush()
        await self.session.commit()
        return assistant_session

    @staticmethod
    def _boundary_for(assistant_session: AssistantSession, boundary: Any) -> Any:
        """The caller's boundary, or one scoped to this session.

        A caller that already holds one **must** pass it — the alert-body path
        does — so that one host is one token across the alert, the gathered
        events and the model's answer. A caller that does not gets a boundary
        scoped to the session, which is the right scope for a conversation:
        tokens from one session cannot resolve under another's map.
        """
        if boundary is not None:
            return boundary
        from app.services import token_boundary as tb

        return tb.in_memory(
            tenant_id="assistant",
            investigation_id=str(assistant_session.id),
        )

    async def add_entry(
        self,
        session_id: UUID,
        *,
        text: str,
        entry_label: str | None = None,
        entry_index: int | None = None,
        boundary: Any = None,
    ) -> AssistantEntry:
        assistant_session = await self._get_session(session_id)
        if assistant_session is None:
            raise ValueError(f"Assistant session {session_id} not found")
        # Every model input becomes an entry through here, which makes this the
        # one place the de-anonymisation table can be kept out of all of them.
        # A caller that assembles evidence from finished reports — the
        # correlated-case narrative does — would otherwise hand the model a
        # table whose whole purpose is undoing the redaction.
        text = strip_resolved_identifiers(text)

        # **And the same argument applies to the identifiers themselves.**
        # b-2 put the alert-body path behind the boundary on 2026-10-21 by
        # tokenising in its own caller. Watching live traffic the same morning
        # showed why that was the wrong layer: two `source_type='manual'`
        # entries went out with **zero scoped tokens and 24 gap-class
        # identifiers**, because the assistant API calls this method directly
        # and never went through that caller (backlog 44a).
        #
        # There are four callers of `add_entry` and three of them were
        # unprotected. So the boundary moves here, where "every model input
        # becomes an entry" already holds — a rule the method enforces rather
        # than one each caller has to remember.
        boundary = self._boundary_for(assistant_session, boundary)
        text = protect_outbound(text, boundary=boundary)

        next_index = entry_index if entry_index is not None else len(assistant_session.entries)
        entry = AssistantEntry(
            session_id=assistant_session.id,
            entry_index=next_index,
            entry_label=entry_label,
            raw_text=text,
            sanitized_text="",
            # The boundary's map travels with the entry, because `run_session`
            # restores from `token_map_json` and a token minted under a map
            # that the restore cannot see is a `[HOST_…]` left standing in the
            # analyst's report. `restore` is forgiving by design, so that
            # failure is silent — which is exactly why it is wired here and
            # not left to a later caller.
            token_map_json=dict(boundary.token_map),
        )
        self.session.add(entry)
        await self.session.flush()
        await self.session.commit()
        return entry

    async def list_sessions(
        self,
        *,
        limit: int = 50,
        offset: int = 0,
        search: str | None = None,
        search_content: bool = False,
        include_generated: bool = False,
    ) -> dict[str, object]:
        """Sessions an analyst started, newest first.

        By default this lists only what a person opened the assistant and typed
        into — `manual` and `from_investigation`. The other two source types are
        the assistant being used as an engine by something else: `alert_body`
        behind Alert Body Investigation and `correlated_case` behind case
        narratives. Those are 22,048 of the 22,675 rows here, they are read on
        the pages that produced them, and listing them buried the 627 sessions
        this tool exists for.

        They are hidden, not gone. `include_generated` brings them back, and
        `get_session` never filtered — the `/assistant?session=<id>` links from
        an alert investigation or a case narrative open exactly as before.

        `search` matches the title. `search_content` extends it to the pasted
        log text, and is opt-in because the cost is not comparable: titles are
        21,568 short strings and answer in 39 ms, while the entry text is 201 MB
        and a common word like "process" appears in 83% of it. A trigram index
        makes a *rare* term fast — a hostname, a hash, "kerberoast" answer in
        about 135 ms — but a common one still has to recheck thousands of
        TOASTed rows, and no index changes that.
        """
        normalized_search = (search or "").strip()
        # Only the columns a list row shows. Without this Postgres detoasts
        # `result_json` and `report_markdown` for every row on the page — the
        # list was 108 kB for five sessions, almost all of it analysis text the
        # card never rendered.
        base_query = select(AssistantSession).options(
            load_only(
                AssistantSession.id,
                AssistantSession.title,
                AssistantSession.mode,
                AssistantSession.status,
                AssistantSession.source_type,
                AssistantSession.linked_investigation_id,
                AssistantSession.error,
                AssistantSession.created_at,
                AssistantSession.updated_at,
                AssistantSession.completed_at,
            )
        )
        # count(*), not count(DISTINCT id). DISTINCT was needed when search
        # joined entries and multiplied each session by its rows; the EXISTS
        # below replaced that join, so nothing duplicates and the de-duplication
        # is pure cost — it sorts every row to discover they were unique.
        count_query = select(func.count()).select_from(AssistantSession)

        if not include_generated:
            analyst_only = AssistantSession.source_type.in_(ANALYST_SOURCE_TYPES)
            base_query = base_query.where(analyst_only)
            count_query = count_query.where(analyst_only)
        if normalized_search:
            pattern = f"%{normalized_search}%"
            title_match = AssistantSession.title.ilike(pattern)
            if search_content:
                # EXISTS rather than a join: the join multiplied every session
                # by its entries and then needed DISTINCT to undo it.
                content_match = select(AssistantEntry.id).where(
                    AssistantEntry.session_id == AssistantSession.id,
                    AssistantEntry.raw_text.ilike(pattern),
                ).exists()
                search_filter = or_(title_match, content_match)
            else:
                search_filter = title_match
            base_query = base_query.where(search_filter)
            count_query = count_query.where(search_filter)

        result = await self.session.execute(
            base_query
            .order_by(AssistantSession.created_at.desc())
            .limit(limit)
            .offset(offset)
        )
        total_result = await self.session.execute(count_query)
        return {
            "items": list(result.scalars().all()),
            "total": int(total_result.scalar_one()),
            "limit": limit,
            "offset": offset,
            "searched_content": bool(normalized_search and search_content),
            "includes_generated": include_generated,
        }

    async def get_daily_alert_metrics(
        self,
        *,
        day: date,
        timezone_offset_minutes: int = 0,
    ) -> dict[str, object]:
        """Return completed alert-analysis volume for one analyst-local day."""
        local_tz = timezone(timedelta(minutes=-timezone_offset_minutes))
        start_local = datetime.combine(day, time.min, tzinfo=local_tz)
        end_local = start_local + timedelta(days=1)
        previous_start_local = start_local - timedelta(days=1)
        start_utc = previous_start_local.astimezone(timezone.utc)
        end_utc = end_local.astimezone(timezone.utc)

        result = await self.session.execute(
            select(AssistantSession.completed_at).where(
                AssistantSession.mode == "alert_analysis",
                AssistantSession.status == "completed",
                AssistantSession.completed_at.is_not(None),
                AssistantSession.completed_at >= start_utc,
                AssistantSession.completed_at < end_utc,
            )
        )

        hourly_counts = [0] * 24
        previous_total = 0
        for completed_at in result.scalars().all():
            if completed_at is None:
                continue
            if completed_at.tzinfo is None:
                completed_at = completed_at.replace(tzinfo=timezone.utc)
            completed_local = completed_at.astimezone(local_tz)
            if completed_local.date() == day:
                hourly_counts[completed_local.hour] += 1
            elif completed_local.date() == day - timedelta(days=1):
                previous_total += 1

        total = sum(hourly_counts)
        peak_hour_index = max(range(24), key=hourly_counts.__getitem__) if total else None
        change_percent = (
            round(((total - previous_total) / previous_total) * 100)
            if previous_total
            else None
        )
        return {
            "date": day.isoformat(),
            "timezone_offset_minutes": timezone_offset_minutes,
            "total": total,
            "previous_total": previous_total,
            "change_percent": change_percent,
            "peak_hour": (
                f"{peak_hour_index:02d}:00-{(peak_hour_index + 1) % 24:02d}:00"
                if peak_hour_index is not None
                else None
            ),
            "hourly": [
                {"hour": f"{hour:02d}:00", "count": count}
                for hour, count in enumerate(hourly_counts)
            ],
        }

    async def get_session(self, session_id: UUID) -> AssistantSession | None:
        return await self._get_session(session_id)

    async def run_session(
        self, session_id: UUID, *, model: str | None = None,
        purpose: str | None = None,
    ) -> AssistantSession:
        """Analyse this session.

        `purpose` names the job for model selection — the caller knows whether
        this is an ingested alert or one an analyst submitted, and the session
        row does not record which. Left unset it falls back to the mode, which
        is the only thing this layer can tell on its own.
        """
        assistant_session = await self._get_session(session_id)
        if assistant_session is None:
            raise ValueError(f"Assistant session {session_id} not found")

        assistant_session.status = "processing"
        assistant_session.error = None
        await self.session.commit()

        try:
            sanitization = sanitize_entries([entry.raw_text for entry in assistant_session.entries])
            for entry, sanitized in zip(assistant_session.entries, sanitization.entries, strict=False):
                entry.sanitized_text = sanitized.sanitized_text
                # **Merge, do not overwrite.** `add_entry` has already put
                # the boundary's scoped tokens here, and the restore below
                # reads this column. Replacing it would drop them, and
                # `_restore_tokens` is forgiving — so the symptom would be a
                # stray `[HOST_a3f9c1_1]` in the analyst's report rather than
                # an error.
                entry.token_map_json = {
                    **(entry.token_map_json or {}),
                    **(sanitized.token_map or {}),
                }

            assistant_session.sanitization_summary_json = sanitization.summary

            merged_token_map: dict[str, str] = {}
            for entry in assistant_session.entries:
                merged_token_map.update(entry.token_map_json or {})

            sanitized_entries = [
                {
                    "entry_label": entry.entry_label,
                    "sanitized_text": entry.sanitized_text,
                }
                for entry in assistant_session.entries
            ]
            raw_entries = [entry.raw_text for entry in assistant_session.entries]

            # One purpose, read twice: it chooses the model and it chooses how
            # much report to write. Derived once here rather than at each call
            # so the two cannot disagree — a run billed as the manual job and
            # written as the automatic one would be very hard to notice.
            #
            # The mode is the fallback, not the answer: correlation is
            # knowable here, but "ingested" versus "an analyst asked for this"
            # is not, so the caller states it.
            #
            # And the fallback is the *assistant's own* job, not the alert body
            # page's. Until 2026-12-28 it was `alert_analysis_manual`,
            # which meant an analyst pasting logs here was silently billed and
            # modelled as a page they were not on: the two differ in what the
            # model is given, not merely in who pressed the button. The alert
            # body path states its purpose explicitly and is unaffected —
            # measured at 29,546 sessions whose first entry is `alert-body`,
            # against 4,453 pasted ones that reached here by fallback.
            effective_purpose = purpose or (
                "incident_correlation"
                if assistant_session.mode == "incident_correlation"
                else "assistant_alert_analysis"
            )

            if assistant_session.mode == "incident_correlation":
                system, user_text = build_incident_correlation_prompt(
                    title=assistant_session.title,
                    sanitized_entries=sanitized_entries,
                    raw_entries=raw_entries,
                    token_map=merged_token_map,
                )
            else:
                system, user_text = build_alert_analysis_prompt(
                    title=assistant_session.title,
                    sanitized_entries=sanitized_entries,
                    raw_entries=raw_entries,
                    token_map=merged_token_map,
                    purpose=effective_purpose,
                )

            report_markdown = await self._call_with_fallback(
                model=model,
                system=system,
                user_text=user_text,
                purpose=effective_purpose,
            )
            # Strip AI-generated parenthetical expansions (e.g. "[IP_1] (10.0.0.1)")
            # before restoring tokens so the final report stays clean.
            cleaned = self._scrub_token_leakage(report_markdown)
            # Restore any tokens Claude used inline, then append the full identifier
            # table so analysts always see every resolved value.
            restored = self._restore_tokens(cleaned, merged_token_map)
            restored, unresolved = self._replace_unresolved_tokens(
                restored, merged_token_map
            )
            # The depth is passed, not used to skip this: a model that drops
            # the filename it was given is a failure mode of every format, and
            # the brief one naming the process in its first paragraph is an
            # instruction rather than a guarantee. What the depth changes is
            # where the sentence lands — see `_ensure_alert_key_observables`.
            if assistant_session.mode == "alert_analysis":
                restored = self._ensure_alert_key_observables(
                    restored, raw_entries, depth=depth_for_purpose(effective_purpose)
                )
            final_report = self._append_resolved_identifiers(
                restored, merged_token_map, written_in=cleaned
            )
            # Recorded, so a token that reached a report is a number somebody
            # can read rather than something only a screenshot reveals.
            # `tokens_written` is the denominator: "2 unresolved" means
            # nothing without how many the model used at all.
            sanitization.summary["tokens_written"] = len(
                {
                    m.group(0)
                    for m in token_boundary.WRITTEN_TOKEN_RE.finditer(cleaned)
                }
            )
            sanitization.summary["tokens_unresolved"] = list(unresolved)
            assistant_session.sanitization_summary_json = dict(sanitization.summary)

            assistant_session.result_json = {
                "mode": assistant_session.mode,
                "title": assistant_session.title,
                "generated_at": datetime.now(timezone.utc).isoformat(),
            }
            assistant_session.report_markdown = final_report
            # The same report before its tokens were resolved. Kept so a later
            # model call — the correlated-case narrative reads finished
            # analyses — can read this one without reading the values it was
            # written to hide. `cleaned` is pre-restoration on purpose:
            # anything after _restore_tokens would defeat the point.
            assistant_session.report_markdown_model_safe = cleaned
            assistant_session.status = "completed"
            assistant_session.completed_at = datetime.now(timezone.utc)
            await self.session.commit()
            reloaded = await self._get_session(session_id)
            return reloaded or assistant_session
        except Exception as exc:
            # **Roll back first, and keep the original reason.**
            #
            # Without the rollback this handler could not write: when the
            # failure left the session's transaction already rolled back,
            # `commit()` raised `PendingRollbackError` — and because that
            # happens *inside* the handler, it replaces the exception being
            # handled. The analyst was then told the analysis failed with
            # "This Session's transaction has been rolled back due to a
            # previous exception during flush. Original exception was: "
            # (that last part empty), while the real reason — a provider
            # timing out, or the Anthropic fallback rejecting our key — was
            # never recorded anywhere.
            #
            # Measured on 2026-12-18: roughly two in five of the longer
            # alert-body analyses, every one of them after ~82 seconds, which
            # is the primary call running long and the fallback then failing.
            # The sectioned report did not create this; it takes longer to
            # generate and so hits the window far more often.
            reason = f"{type(exc).__name__}: {exc}"
            try:
                # Best effort and separately guarded: a session that cannot
                # roll back may still be perfectly able to write.
                await self.session.rollback()
            except Exception:
                logger.debug("Could not roll back before recording the failure")
            try:
                assistant_session.status = "failed"
                assistant_session.error = reason
                await self.session.commit()
            except Exception:
                # Recording the failure must never replace it. The raise
                # below is the one the caller needs.
                logger.exception(
                    "Could not record the failure of assistant session %s; "
                    "the original error was: %s", session_id, reason
                )
            raise

    async def create_from_investigation(self, investigation_id: UUID) -> AssistantSession:
        result = await self.session.execute(
            select(Investigation).where(Investigation.id == investigation_id)
        )
        investigation = result.scalar_one_or_none()
        if investigation is None:
            raise ValueError(f"Investigation {investigation_id} not found")

        assistant_session = await self.create_session(
            title=f"Investigation {investigation.domain}",
            mode="incident_correlation",
            source_type="from_investigation",
            linked_investigation_id=investigation.id,
        )
        await self.add_entry(
            assistant_session.id,
            text=(
                f"Investigation domain: {investigation.domain}\n"
                f"Observable type: {investigation.observable_type}\n"
                f"State: {investigation.state}\n"
                f"Risk score: {investigation.risk_score}\n"
            ),
            entry_label="investigation-summary",
            entry_index=0,
        )
        return await self._get_session(assistant_session.id)  # type: ignore[return-value]

    async def _get_session(self, session_id: UUID) -> AssistantSession | None:
        result = await self.session.execute(
            select(AssistantSession)
            .options(selectinload(AssistantSession.entries))
            .where(AssistantSession.id == session_id)
        )
        return result.scalar_one_or_none()

    async def _call_with_fallback(
        self, *, model: str | None, system: str, user_text: str,
        purpose: str | None = None,
    ) -> str:
        """Call a model for this job, keeping the other vendor as a fallback.

        `model` is an explicit per-call override and still bypasses everything,
        including the fallback — that is what a caller naming one model means.
        `purpose` is the softer instruction: it picks which vendor is tried
        first and with which model, from the assignment made in Settings, and
        leaves the other vendor in place to catch an outage.
        """
        if model:
            if model.startswith("claude-"):
                return await self._call_claude(model=model, system=system, user_text=user_text)
            return await self._call_openai(model=model, system=system, user_text=user_text)

        env_openai = (getattr(self.settings, "openai_model", None) or PRIMARY_MODEL).strip()
        env_anthropic = (getattr(self.settings, "anthropic_model", None) or FALLBACK_MODEL).strip()
        primary_model, fallback_model = env_openai, env_anthropic
        prefer_anthropic = False

        if purpose:
            from app.services import ai_model_registry

            # In a thread: a blocking DB read on the event loop is what made
            # the API health page time out, and this is the same mistake.
            choice = await asyncio.to_thread(
                ai_model_registry.resolve_sync, purpose, self.settings
            )
            prefer_anthropic = choice.vendor == "anthropic"
            primary_model = env_openai if prefer_anthropic else choice.model
            fallback_model = choice.model if prefer_anthropic else env_anthropic
            if choice.reason:
                logger.warning("Assistant model choice not honoured: %s", choice.reason)

        if self.settings.openai_api_key and not prefer_anthropic:
            try:
                logger.info("Assistant primary model=%s", primary_model)
                text = await self._call_openai(model=primary_model, system=system, user_text=user_text)
                if text.strip():
                    return text
                logger.warning("Assistant OpenAI returned empty output; falling back to Claude Haiku 4.5")
            except Exception as exc:
                logger.warning(
                    "Assistant OpenAI call failed (%s: %s); falling back to Claude Haiku 4.5",
                    type(exc).__name__,
                    exc,
                )

        if not self.settings.anthropic_api_key:
            raise ValueError(
                "Both primary (OpenAI) and fallback (Claude Haiku 4.5) are unavailable: "
                "OPENAI_API_KEY and ANTHROPIC_API_KEY are both unset."
            )
        logger.info("Assistant fallback model=%s", fallback_model)
        return await self._call_claude(model=fallback_model, system=system, user_text=user_text)

    def _max_output_tokens(self) -> int:
        """How much report the model is allowed to write.

        **This was hard-coded at 4096 and that is why reports were cut off.**
        The detailed alert report is nine sections with a chronology table, an
        indicator table and a ticket body; measured on the 8 most recent
        detailed reports, 3 stopped mid-structure and 2 of those lost sections
        5 through 9 *and* the final `Resolution:` line, so they reached an
        analyst carrying no disposition at all. One was cut inside a table row
        in section 4.

        A length check cannot see this — a report truncated inside section 4
        is still long — which is why it survived in plain sight.

        `analyst_max_output_tokens` (16,000) already existed and is what
        `analyst/orchestrator` uses; this path simply never read it. Clamped
        the same way, so a misconfigured zero cannot produce an empty report.
        """
        configured = getattr(self.settings, "analyst_max_output_tokens", 16000)
        try:
            value = int(configured or 0)
        except (TypeError, ValueError):
            value = 0
        return max(1024, value or 16000)

    async def _call_openai(self, *, model: str, system: str, user_text: str) -> str:
        client = AsyncOpenAI(api_key=self.settings.openai_api_key)
        record_provider_request("openai")
        response = await client.responses.create(
            model=model,
            input=[
                {"role": "system", "content": system},
                {"role": "user", "content": user_text},
            ],
            max_output_tokens=self._max_output_tokens(),
        )
        record_from_response("openai", model, response)
        raw_text = getattr(response, "output_text", None) or ""
        if raw_text:
            return raw_text
        chunks: list[str] = []
        for item in getattr(response, "output", []) or []:
            for content in getattr(item, "content", []) or []:
                text = getattr(content, "text", None)
                if text:
                    chunks.append(text)
        return "\n".join(chunks).strip()

    async def _call_claude(self, *, model: str, system: str, user_text: str) -> str:
        client = anthropic.AsyncAnthropic(api_key=self.settings.anthropic_api_key)
        record_provider_request("anthropic")
        response = await client.messages.create(
            model=model,
            max_tokens=self._max_output_tokens(),
            system=system,
            messages=[{"role": "user", "content": user_text}],
        )
        record_from_response("anthropic", model, response)
        return response.content[0].text if response and response.content else ""

    async def export_session_markdown(self, session_id: UUID) -> str:
        assistant_session = await self._get_session(session_id)
        if assistant_session is None:
            raise ValueError(f"Assistant session {session_id} not found")
        return assistant_session.report_markdown or ""

    def _scrub_token_leakage(self, text: str) -> str:
        """Remove parenthetical values the AI adds after tokens despite instructions.

        e.g. "[ACCOUNT_1] (povgrp\\pom29)" → "[ACCOUNT_1]"

        Matches through `WRITTEN_TOKEN_RE`, so it sees the scoped tokens
        production actually mints. It previously matched `[A-Z]+_\\d+` alone
        and so had been a no-op on every real report since the fingerprint was
        added to the grammar.
        """
        return re.sub(
            r"(" + token_boundary.WRITTEN_TOKEN_RE.pattern + r")\s*\([^)]{1,200}\)",
            r"\1",
            text,
            flags=re.IGNORECASE,
        )

    def _restore_tokens(self, text: str, token_map: dict[str, str]) -> str:
        """Values back in, however the model wrote the token.

        The hand-rolled passes this replaces — a plain replace, a
        markdown-escaped replace and a case-insensitive `re.sub` per token —
        all required the token to be byte-exact apart from its brackets, and
        all of them matched only tokens this map holds. `restore_written` is
        the one implementation and is tolerant of the model dropping the
        closing bracket, which is measured, not hypothetical.

        The `re.sub` that used to live here carried a hard-won detail that the
        shared function keeps structurally: a replacement value is never
        parsed as a template. `POVGRP\\dom29` carries `\\d`, and as a template
        that raised "bad escape \\d" and lost the whole narrative for any
        alert naming a `DOMAIN\\user` account or a Windows path.
        """
        return token_boundary.restore_written(text, token_map).text

    _UNRESOLVED_TOKEN_LABELS: dict[str, str] = {
        "HOST": "the affected host",
        "ACCOUNT": "the affected account",
        "EMAIL": "the affected email address",
        "SID": "the affected security identifier",
        "IP": "the affected IP address",
    }

    def _label_for_unresolved(self, prefix: str) -> str:
        return self._UNRESOLVED_TOKEN_LABELS.get(
            prefix.upper(), "the affected identifier"
        )

    def _replace_unresolved_tokens(
        self, text: str, token_map: dict[str, str]
    ) -> tuple[str, tuple[str, ...]]:
        """Readable prose in place of a token nothing can resolve.

        Returns what it replaced as well as the text. A token reaching an
        analyst's screen is a defect, and for as long as this returned only a
        string there was no number anywhere that said it had happened — which
        is why it took a screenshot to find.
        """
        restored = token_boundary.restore_written(
            text, token_map, label_for=self._label_for_unresolved
        )
        return restored.text, restored.unresolved

    _TOKEN_CATEGORY: dict[str, str] = {
        "IP": "IP Address",
        "HOST": "Hostname",
        "EMAIL": "Email Address",
        "ACCOUNT": "Account",
        "SID": "Security Identifier",
    }
    _TOKEN_RE = re.compile(r"^\[([A-Z]+)_(\d+)\]$")

    def _append_resolved_identifiers(
        self, report: str, token_map: dict[str, str], *, written_in: str = ""
    ) -> str:
        """The identifier table, for the tokens this report actually used.

        Two changes from the version that shipped, both of which had made this
        dead or useless:

        **It can see scoped tokens.** It matched `^\\[[A-Z]+_\\d+\\]$`, so once
        the grammar gained a fingerprint every key failed the match and the
        table was empty on every real report.

        **It lists what the model wrote, not the whole map.** The map holds
        every identifier in the evidence — 773 of them on the run that
        prompted this — while a report cites a handful. Appending all of them
        would bury the report under a table nobody reads, and `written_in` is
        the pre-restoration text, which is precisely the set of tokens the
        report refers to.
        """
        if not token_map:
            return report
        canonical = {
            token_boundary.canonical_token(key): value
            for key, value in token_map.items()
        }
        rows: list[str] = []
        seen: set[str] = set()
        for match in token_boundary.WRITTEN_TOKEN_RE.finditer(written_in or ""):
            prefix = match.group("prefix").upper()
            fingerprint = (match.group("fingerprint") or "").lower()
            scope = f"{fingerprint}_" if fingerprint else ""
            token = f"[{prefix}_{scope}{match.group('index')}]"
            if token in seen or token not in canonical:
                continue
            seen.add(token)
            category = self._TOKEN_CATEGORY.get(prefix, prefix.title())
            rows.append(f"| `{token}` | {category} | `{canonical[token]}` |")
        if not rows:
            return report
        table = (
            "\n\n---\n\n## Resolved Identifiers\n\n"
            "Sensitive values were redacted before AI analysis. "
            "The table below maps every token this report used to its original value:\n\n"
            "| Token | Category | Value |\n"
            "|-------|----------|-------|\n"
            + "\n".join(sorted(rows))
        )
        return report + table

    def _ensure_alert_key_observables(
        self, report: str, raw_entries: list[str], *, depth: str = "concise"
    ) -> str:
        """Add one readable sentence when the model omits core endpoint observables.

        `depth` decides only where the sentence goes when no disposition line
        can be found. For the ticket formats the fallback builds a `SOC
        Resolution:` heading and folds the report under it; for the brief
        format that would put back the ticket scaffolding the format exists
        to leave out, so the sentence is simply appended.
        """
        observables = self._extract_endpoint_observables(raw_entries)
        if not observables:
            return report
        core: list[tuple[str, str]] = []
        for label, value in observables:
            if label in {"process", "object file"}:
                core.append((label, PureWindowsPath(value).name or value))
            elif label in {"endpoint", "SHA-1", "SHA-256", "MD5", "process SHA-1", "process SHA-256", "process MD5"}:
                core.append((label, value))
        if not core:
            return report
        report_folded = report.casefold()
        if all(value.casefold() in report_folded for _, value in core):
            return report

        endpoint = next((value for label, value in core if label == "endpoint"), "")
        process = next((value for label, value in core if label == "process"), "")
        object_file = next((value for label, value in core if label == "object file"), "")
        hash_item = next(((label, value) for label, value in core if "SHA" in label or "MD5" in label), None)
        clauses: list[str] = []
        if process:
            clauses.append(f"the process as {process}")
        if endpoint:
            clauses.append(f"the endpoint as {endpoint}")
        if object_file:
            clauses.append(f"the extracted file as {object_file}")
        sentence = "The observed evidence identifies " + self._join_natural_clauses(clauses) + "."
        if hash_item:
            sentence += f" Its {hash_item[0]} is {hash_item[1]}."

        # **Insert before the disposition, never after it.**
        #
        # The alert-analysis format is "SOC Resolution: … / Resolution: <one
        # sentence>", and that final line is the whole point of the ticket.
        # Appending to the end of the report would land this sentence after the
        # disposition, so the resolution would no longer be the last thing an
        # analyst reads — and the observables belong with the narrative anyway.
        #
        # Matched as a LINE, with any markdown heading marks, not as the
        # literal "\nresolution:". The detailed format writes the same two
        # labels as headings — `## Resolution:` — and a literal search for the
        # bare word found neither, fell through to the "soc resolution is
        # present" branch, and appended this sentence after the disposition:
        # the one placement the paragraph above forbids.
        folded = report.casefold()
        marker = -1
        for pattern in (self._RESOLUTION_LINE_RE, self._DISPOSITION_LINE_RE):
            for found in pattern.finditer(report):
                marker = found.start()
        if marker != -1:
            head, tail = report[:marker], report[marker:]
            return head.rstrip() + " " + sentence + "\n\n" + tail
        if depth != "brief" and "soc resolution" not in folded:
            return f"SOC Resolution:\n\n{report.strip()} {sentence}".strip()
        return report.rstrip() + " " + sentence

    #: The final disposition line, in either ticket format: `Resolution:` on
    #: its own line, with or without the heading marks the detailed format
    #: gives it. Anchored to a line start so "SOC Resolution:" cannot match it.
    _RESOLUTION_LINE_RE = re.compile(r"^#{0,6}[ \t]*resolution:[ \t]*$", re.I | re.M)

    #: The brief format's closing line, which carries its verdict inline —
    #: `Disposition: benign — reason` — so unlike the two above it is a label
    #: *followed by* content rather than a heading over a paragraph. Requiring
    #: something after the colon is what keeps it from matching a bare word.
    _DISPOSITION_LINE_RE = re.compile(r"^#{0,6}[ \t]*disposition:[ \t]*\S", re.I | re.M)

    @staticmethod
    def _join_natural_clauses(clauses: list[str]) -> str:
        if not clauses:
            return "the relevant endpoint activity"
        if len(clauses) == 1:
            return clauses[0]
        if len(clauses) == 2:
            return f"{clauses[0]} and {clauses[1]}"
        return ", ".join(clauses[:-1]) + f", and {clauses[-1]}"

    @staticmethod
    def _extract_endpoint_observables(raw_entries: list[str]) -> list[tuple[str, str]]:
        observables: list[tuple[str, str]] = []
        seen: set[tuple[str, str]] = set()

        def add(label: str, value: object) -> None:
            text = str(value or "").strip()
            key = (label, text.casefold())
            if not text or key in seen:
                return
            seen.add(key)
            observables.append((label, text[:700]))

        field_labels = {
            "processFilePath": "process",
            "processCmd": "command line",
            "objectFilePath": "object file",
            "objectFileHashSha1": "SHA-1",
            "objectFileHashSha256": "SHA-256",
            "objectFileHashMd5": "MD5",
            "processFileHashSha1": "process SHA-1",
            "processFileHashSha256": "process SHA-256",
            "processFileHashMd5": "process MD5",
        }

        for raw in raw_entries:
            try:
                payload = json.loads(raw)
            except (TypeError, json.JSONDecodeError):
                continue
            if not isinstance(payload, dict):
                continue
            endpoint = payload.get("endpoint") or {}
            if isinstance(endpoint, dict):
                add("endpoint", endpoint.get("name"))
            for detection in payload.get("filters") or []:
                if not isinstance(detection, dict):
                    continue
                add("detection", detection.get("name"))
                add("severity", detection.get("level"))
                tactics = [str(value) for value in detection.get("tactics") or [] if value]
                techniques = [str(value) for value in detection.get("techniques") or [] if value]
                if tactics or techniques:
                    add("ATT&CK", ", ".join([*tactics, *techniques]))
                for highlighted in detection.get("highlightedObjects") or []:
                    if not isinstance(highlighted, dict):
                        continue
                    field = str(highlighted.get("field") or "")
                    label = field_labels.get(field)
                    if label:
                        add(label, highlighted.get("value"))
            if observables:
                break
        return observables
