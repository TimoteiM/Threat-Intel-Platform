"""One model completion, OpenAI first and Anthropic as fallback.

**Why this module exists.** Five modules already carry their own copy of this
dance — `attack_ai_service`, `email_ai_interpreter_service`, `assistant_service`,
`investigation_case_story_service` and `analyst/orchestrator` — each with its
own idea of how the job's model is resolved, whether the provider request is
metered, and what happens when the primary returns empty. That is the shape
this codebase has recorded as "the second implementation is the stale one", and
the analysis loop needed a sixth. It gets this instead, and the five are the
set to converge on it.

What it does **not** do, deliberately:

* It does not protect identifiers. The caller owns the token boundary, because
  the caller is the one that knows which boundary minted the tokens in the text
  it is sending. A helper that quietly tokenised would mint from a fresh map
  and persist an empty one.
* It does not parse. `complete` returns the provider's text and
  `complete_json` adds exactly one thing: the JSON object the model was asked
  for, or `None`. A caller that wants a schema validates it itself.

The fallback is a real fallback, not a second chance at the same thing: an
empty primary response is treated as a failure, because a model that returns
nothing has not answered.
"""

from __future__ import annotations

import json
import logging
import re
from typing import Any

logger = logging.getLogger(__name__)

#: Cap on a single completion. Generous for a structured answer and far below
#: the prompt ceiling — this bounds the *output*, which is the part a model can
#: run away with.
DEFAULT_MAX_TOKENS = 2048


class ModelUnavailable(RuntimeError):
    """Neither provider produced text.

    Raised rather than returned as an empty string so a caller cannot mistake
    "the model said nothing" for "the model said there is nothing", which is
    the absence-as-value defect this codebase keeps finding.
    """


def complete(
    system: str,
    user: str,
    *,
    purpose: str,
    scope: str,
    max_tokens: int = DEFAULT_MAX_TOKENS,
    model: str | None = None,
) -> str:
    """The model's text for one (system, user) pair.

    `purpose` is an `ai_model_registry` job key, so the deployment's choice for
    that job decides the model; `model` overrides it. `scope` is the label the
    provider-usage meter records against.
    """
    from app.config import get_settings
    from app.services import ai_model_registry
    from app.services.ai_cost_service import record_from_response
    from app.services.provider_usage_metrics import record_provider_request

    settings = get_settings()
    choice = ai_model_registry.resolve_sync(purpose, settings)
    if choice.reason:
        logger.warning("Model choice not honoured for %s: %s", purpose, choice.reason)
    chosen = (model or choice.model or settings.openai_model or "").strip()

    failures: list[str] = []

    # The OpenAI branch declines a `claude-` id, so a job assigned to Anthropic
    # routes there without any further branching.
    if settings.openai_api_key and not chosen.startswith("claude-"):
        try:
            import openai

            client = openai.OpenAI(api_key=settings.openai_api_key)
            record_provider_request("openai", scope=scope)
            response = client.responses.create(
                model=chosen or settings.openai_model,
                input=[
                    {"role": "system", "content": system},
                    {"role": "user", "content": user},
                ],
                max_output_tokens=max_tokens,
            )
            record_from_response("openai", chosen or settings.openai_model, response)
            text = getattr(response, "output_text", None) or ""
            if text.strip():
                return text
            failures.append("openai returned an empty response")
        except Exception as exc:  # noqa: BLE001 — the fallback is the handler
            failures.append(f"openai: {exc}")
            logger.warning("%s: OpenAI call failed (%s), trying fallback", scope, exc)

    if not settings.anthropic_api_key:
        failures.append("no anthropic key configured")
        raise ModelUnavailable("; ".join(failures) or "no provider configured")

    try:
        import anthropic

        client = anthropic.Anthropic(api_key=settings.anthropic_api_key)
        record_provider_request("anthropic", scope=scope)
        message = client.messages.create(
            model=(
                choice.model
                if choice.vendor == "anthropic" and choice.model
                else settings.anthropic_model
            ),
            max_tokens=max_tokens,
            system=system,
            messages=[{"role": "user", "content": user}],
        )
        text = message.content[0].text if message and message.content else ""
        if text.strip():
            return text
        failures.append("anthropic returned an empty response")
    except Exception as exc:  # noqa: BLE001
        failures.append(f"anthropic: {exc}")
        logger.warning("%s: fallback call failed (%s)", scope, exc)

    raise ModelUnavailable("; ".join(failures))


_FENCE = re.compile(r"```(?:json)?\s*(.*?)\s*```", re.S)


def extract_json(text: str) -> Any | None:
    """The JSON value in `text`, or `None`.

    Models fence their JSON, prefix it with a sentence, or both, and a caller
    that does `json.loads` on the raw text gets an exception for a response
    that was perfectly usable. Three attempts, narrowest first: the whole
    string, the contents of a fenced block, then the outermost brace- or
    bracket-delimited span.

    Returns `None` rather than raising, because "the model did not return JSON"
    is a thing the caller must record as a gap, not a crash.
    """
    if not text or not text.strip():
        return None

    candidates = [text.strip()]
    fenced = _FENCE.search(text)
    if fenced:
        candidates.append(fenced.group(1).strip())
    for opener, closer in (("{", "}"), ("[", "]")):
        start = text.find(opener)
        end = text.rfind(closer)
        if start != -1 and end > start:
            candidates.append(text[start : end + 1])

    for candidate in candidates:
        try:
            return json.loads(candidate)
        except (ValueError, TypeError):
            continue
    return None


def complete_json(
    system: str,
    user: str,
    *,
    purpose: str,
    scope: str,
    max_tokens: int = DEFAULT_MAX_TOKENS,
    model: str | None = None,
) -> tuple[Any | None, str]:
    """`(parsed, raw_text)`.

    Both are returned because the raw text is the evidence for what the model
    actually said when the parse fails, and a caller recording a gap should be
    able to quote it.
    """
    raw = complete(
        system, user, purpose=purpose, scope=scope,
        max_tokens=max_tokens, model=model,
    )
    return extract_json(raw), raw
