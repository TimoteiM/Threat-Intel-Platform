"""
Analyst Orchestrator — calls the LLM and handles follow-up iterations.

Flow:
1. Build prompt from evidence
2. Call the configured OpenAI model (primary)
3. Fallback to Claude Haiku 4.5 when primary fails or returns empty
4. Parse response
5. If analyst requests more data → return with data_needed
6. Caller (task) collects additional data and re-invokes
"""

from __future__ import annotations

import asyncio
import logging
from typing import Optional

import anthropic
from openai import AsyncOpenAI

from app.analyst.prompt_builder import build_messages
from app.analyst.response_parser import parse_response
from app.config import get_settings
from app.models.enums import InvestigationState
from app.models.schemas import AnalystReport, CollectedEvidence
from app.services.ai_cost_service import record_from_response

logger = logging.getLogger(__name__)

DEFAULT_PRIMARY_MODEL = "gpt-5.6-luna"
DEFAULT_FALLBACK_MODEL = "claude-haiku-4-5-20251001"
PRIMARY_MODEL = DEFAULT_PRIMARY_MODEL
FALLBACK_MODEL = DEFAULT_FALLBACK_MODEL


async def run_analyst(
    evidence: CollectedEvidence,
    iteration: int = 0,
    max_iterations: int = 3,
    previous_response: Optional[str] = None,
) -> tuple[AnalystReport, str]:
    """
    Call the configured LLM with evidence and return a structured report.

    Always tries the configured OpenAI model first; falls back to Claude Haiku 4.5 on any
    failure or empty response.

    Args:
        evidence: Collected evidence object
        iteration: Current follow-up iteration (0 = first pass)
        max_iterations: Maximum follow-up rounds
        previous_response: Previous model response (for follow-ups)

    Returns:
        (AnalystReport, actual_model_id) — report plus the model that produced it
    """
    settings = get_settings()

    system, messages = build_messages(
        evidence=evidence,
        iteration=iteration,
        max_iterations=max_iterations,
        previous_response=previous_response,
    )
    message_chars = sum(
        len(str(message.get("content") or ""))
        for message in messages
        if isinstance(message, dict)
    )
    prompt_chars = len(system) + message_chars
    logger.info(
        "[%s] Analyst prompt size: chars=%s system_chars=%s message_chars=%s messages=%s",
        evidence.investigation_id,
        prompt_chars,
        len(system),
        message_chars,
        len(messages),
    )

    env_openai = (settings.openai_model or DEFAULT_PRIMARY_MODEL).strip() or DEFAULT_PRIMARY_MODEL
    env_anthropic = (settings.anthropic_model or DEFAULT_FALLBACK_MODEL).strip() or DEFAULT_FALLBACK_MODEL

    # Which model answers this job, as chosen in Settings. Resolved in a thread
    # because the lookup is a blocking database read and this is the event
    # loop — the same reason `/api/admin/api-health` is wrapped.
    #
    # The choice decides which vendor is tried *first* and with which model; it
    # does not remove the other one. A provider incident would otherwise turn a
    # pinned job into a dead feature, which is the worse failure.
    from app.services import ai_model_registry

    choice = await asyncio.to_thread(
        ai_model_registry.resolve_sync, "indicator_investigation", settings
    )
    prefer_anthropic = choice.vendor == "anthropic"
    primary_model = env_openai if prefer_anthropic else choice.model
    fallback_model = choice.model if prefer_anthropic else env_anthropic
    if choice.reason:
        # A chosen vendor that could not be used. Logged rather than dropped:
        # Settings shows the choice, so the log has to say it was not honoured.
        logger.warning(
            "[%s] Analyst model choice not honoured: %s",
            evidence.investigation_id, choice.reason,
        )
    max_output_tokens = max(1024, int(getattr(settings, "analyst_max_output_tokens", 8192) or 8192))

    raw_text = ""
    actual_model = primary_model

    # ── Primary: OpenAI ──────────────────────────────────────────────────────
    # Skipped entirely when this job is assigned to Anthropic, which is what
    # makes the assignment mean "run it here" rather than "run it here if
    # OpenAI happens to fail".
    if settings.openai_api_key and not prefer_anthropic:
        try:
            logger.info(
                f"[{evidence.investigation_id}] Calling primary analyst "
                f"(iteration {iteration}/{max_iterations}, model={primary_model}, max_output_tokens={max_output_tokens})"
            )
            raw_text = await _call_openai(
                api_key=settings.openai_api_key,
                model=primary_model,
                system=system,
                messages=messages,
                max_output_tokens=max_output_tokens,
                investigation_id=str(evidence.investigation_id),
            )
            if raw_text.strip():
                logger.info(
                    f"[{evidence.investigation_id}] OpenAI response received, "
                    f"length={len(raw_text)}"
                )
            else:
                logger.warning(
                    f"[{evidence.investigation_id}] OpenAI returned empty output - "
                    "will fall back to Claude Haiku 4.5"
                )
                raw_text = ""
        except Exception as exc:
            logger.warning(
                f"[{evidence.investigation_id}] OpenAI call failed "
                f"({type(exc).__name__}: {exc}) - will fall back to Claude Haiku 4.5"
            )
            raw_text = ""
    elif prefer_anthropic:
        # Not a warning: this is the configured behaviour, not a degradation.
        logger.info(
            f"[{evidence.investigation_id}] Indicator investigations are assigned to "
            f"Anthropic ({fallback_model}) in Settings — calling it directly"
        )
    else:
        logger.warning(
            f"[{evidence.investigation_id}] OPENAI_API_KEY not set — "
            "skipping primary, using Claude Haiku 4.5 directly"
        )

    # ── Fallback: Claude Haiku 4.5 ───────────────────────────────────────────
    if not raw_text.strip():
        if not settings.anthropic_api_key:
            raise ValueError(
                "Both primary (OpenAI) and fallback (Claude Haiku 4.5) are unavailable: "
                "OPENAI_API_KEY and ANTHROPIC_API_KEY are both unset."
            )
        actual_model = fallback_model
        logger.info(
            f"[{evidence.investigation_id}] Calling fallback analyst "
            f"(iteration {iteration}/{max_iterations}, model={fallback_model}, max_output_tokens={max_output_tokens})"
        )
        raw_text = await _call_claude(
            api_key=settings.anthropic_api_key,
            model=fallback_model,
            system=system,
            messages=messages,
            max_tokens=max_output_tokens,
            investigation_id=str(evidence.investigation_id),
        )
        logger.info(
            f"[{evidence.investigation_id}] Claude Haiku 4.5 response received, "
            f"length={len(raw_text)}"
        )

    logger.debug(f"[{evidence.investigation_id}] Analyst raw response length: {len(raw_text)}")

    # ── Parse response ────────────────────────────────────────────────────────
    report = parse_response(raw_text)

    logger.info(
        f"[{evidence.investigation_id}] Analyst result: "
        f"classification={report.classification.value}, "
        f"confidence={report.confidence.value}, "
        f"state={report.investigation_state.value}, "
        f"risk_score={report.risk_score}, "
        f"model={actual_model}"
    )

    # ── Handle follow-up requests ─────────────────────────────────────────────
    if (
        report.investigation_state == InvestigationState.INSUFFICIENT_DATA
        and report.data_needed
        and iteration < max_iterations
    ):
        logger.info(
            f"[{evidence.investigation_id}] Analyst requests additional data "
            f"(iteration {iteration + 1}): {report.data_needed}"
        )

    return report, actual_model


async def _call_claude(
    api_key: str,
    model: str,
    system: str,
    messages: list[dict],
    max_tokens: int,
    investigation_id: str = "",
) -> str:
    """Call Anthropic Claude."""
    client = anthropic.AsyncAnthropic(api_key=api_key)
    response = await client.messages.create(
        model=model,
        max_tokens=max_tokens,
        system=system,
        messages=[*messages, {"role": "assistant", "content": "{"}],
    )
    record_from_response("anthropic", model, response)
    usage = getattr(response, "usage", None)
    if usage is not None:
        logger.info(
            "[%s] Claude usage: model=%s input_tokens=%s output_tokens=%s cache_creation_input_tokens=%s cache_read_input_tokens=%s",
            investigation_id,
            model,
            getattr(usage, "input_tokens", None),
            getattr(usage, "output_tokens", None),
            getattr(usage, "cache_creation_input_tokens", None),
            getattr(usage, "cache_read_input_tokens", None),
        )
    text = response.content[0].text if response and response.content else ""
    stripped = text.lstrip()
    if not stripped:
        return ""
    return stripped if stripped.startswith("{") else "{" + stripped


async def _call_openai(
    api_key: str,
    model: str,
    system: str,
    messages: list[dict],
    max_output_tokens: int,
    investigation_id: str = "",
) -> str:
    """Call OpenAI Responses API."""
    client = AsyncOpenAI(api_key=api_key)
    input_messages = [{"role": "system", "content": system}] + messages
    response = await client.responses.create(
        model=model,
        input=input_messages,
        max_output_tokens=max_output_tokens,
        store=False,
    )
    record_from_response("openai", model, response)
    usage = getattr(response, "usage", None)
    if usage is not None:
        logger.info(
            "[%s] OpenAI usage: model=%s input_tokens=%s output_tokens=%s total_tokens=%s",
            investigation_id,
            model,
            getattr(usage, "input_tokens", None),
            getattr(usage, "output_tokens", None),
            getattr(usage, "total_tokens", None),
        )

    raw_text = getattr(response, "output_text", None) or ""
    if raw_text:
        return raw_text

    # Defensive fallback for SDK format variations
    chunks: list[str] = []
    for item in getattr(response, "output", []) or []:
        for content in getattr(item, "content", []) or []:
            text = getattr(content, "text", None)
            if text:
                chunks.append(text)
    return "\n".join(chunks).strip()
