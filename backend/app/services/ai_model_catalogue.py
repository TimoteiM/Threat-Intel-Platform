"""The models each provider will actually accept, asked of the provider.

Typing a model id by hand is how you discover a typo in production, so Settings
offers a list. The list is **fetched from the vendor's own API**, not written
down here: model ids change every few weeks, and a hardcoded catalogue is wrong
the moment it ships. The evidence that a model exists is the provider saying
so.

What this does not claim
------------------------
**It is not a capability check.** `GET /v1/models` returns ids and nothing about
what they can do, so the only honest filter is to remove the families that
plainly cannot answer a text prompt. Measured against the live account on
2026-12-18: 94 ids, of which 45 are image, realtime, audio, live, tts,
embedding, moderation, transcription or speech models. Those are excluded by
name because offering them would fill the dropdown with models that fail on
first use. The remaining 49 are offered as-is — whether a given one is good at
reading an alert is not something this endpoint can know.

**It never blocks the page.** A provider that cannot be reached, or whose key is
rejected, returns an empty list and a reason. The UI then shows the reason and
falls back to a text field, because a provider outage must not make a model
unchangeable.
"""

from __future__ import annotations

import logging
import time
from dataclasses import dataclass, field
from typing import Any

logger = logging.getLogger(__name__)

#: Families that cannot answer a text prompt, matched as substrings of the id.
#: Derived from the live account's own listing rather than from documentation:
#: every one of these was present and would have been offered.
NON_TEXT_MARKERS: tuple[str, ...] = (
    "image", "realtime", "audio", "live", "tts", "embedding",
    "moderation", "transcribe", "whisper", "dall-e", "sora",
)

#: How long a fetched list is reused. The listing changes on the vendor's
#: release cadence, not ours, and this is called on every Settings page load —
#: two uncached provider round-trips per render is a slow page for a list that
#: is the same all week. `resolve()` deliberately has no cache; this is a
#: different question with a different cost, which is why the rule differs.
TTL_SECONDS = 600


@dataclass
class _Cached:
    models: list[dict[str, Any]]
    reason: str | None
    at: float = field(default_factory=time.monotonic)

    def fresh(self) -> bool:
        return (time.monotonic() - self.at) < TTL_SECONDS


_CACHE: dict[str, _Cached] = {}


def is_text_model(model_id: str) -> bool:
    """Whether an id is plausibly able to answer a text prompt.

    Name-based, and therefore a heuristic — stated plainly rather than dressed
    up, because the listing carries no capability field to check instead.
    """
    lowered = str(model_id or "").lower()
    return bool(lowered) and not any(m in lowered for m in NON_TEXT_MARKERS)


def _openai_models(settings: Any) -> tuple[list[dict[str, Any]], str | None]:
    import openai

    client = openai.OpenAI(api_key=settings.openai_api_key, timeout=15.0, max_retries=1)
    ids = sorted({str(m.id) for m in client.models.list() if is_text_model(str(m.id))})
    return [{"id": i, "label": i} for i in ids], None


def _anthropic_models(settings: Any) -> tuple[list[dict[str, Any]], str | None]:
    import anthropic

    client = anthropic.Anthropic(
        api_key=settings.anthropic_api_key, timeout=15.0, max_retries=1
    )
    found: list[dict[str, Any]] = []
    # Paginated. Every Anthropic model answers text, so no filter is applied —
    # applying one anyway would be inventing a restriction the vendor does not
    # have.
    for model in client.models.list(limit=100):
        found.append({
            "id": str(model.id),
            # Anthropic returns a human name; OpenAI does not, hence the
            # separate field rather than assuming the id is presentable.
            "label": str(getattr(model, "display_name", "") or model.id),
        })
    found.sort(key=lambda m: m["id"], reverse=True)
    return found, None


_FETCHERS = {"openai": _openai_models, "anthropic": _anthropic_models}


def for_vendor(
    vendor_key: str, settings: Any, *, refresh: bool = False
) -> tuple[list[dict[str, Any]], str | None]:
    """`(models, reason)` for one provider. Never raises.

    `reason` is set only when the list could not be fetched, and says which
    nothing it is — an unset key and a rejected key send a reader to different
    places, and both would otherwise show as "no models".
    """
    from app.services.ai_model_registry import VENDORS_BY_KEY

    vendor = VENDORS_BY_KEY.get(vendor_key)
    if vendor is None:
        return [], f"{vendor_key!r} is not a provider this build can call."

    if not str(getattr(settings, vendor.key_field, "") or "").strip():
        return [], (
            f"{vendor.label} has no API key set, so its models cannot be "
            f"listed. Set {vendor.key_field.upper()} in the environment."
        )

    cached = _CACHE.get(vendor_key)
    if cached is not None and cached.fresh() and not refresh:
        return list(cached.models), cached.reason

    try:
        models, reason = _FETCHERS[vendor_key](settings)
    except Exception as exc:  # noqa: BLE001
        # The message carries the provider's own words. A 401 here is the most
        # useful thing this endpoint can report: it means every call this
        # platform makes to that provider is failing, not just the listing.
        detail = str(exc)
        if "authentication" in detail.lower() or "401" in detail:
            reason = (
                f"{vendor.label} rejected the configured API key, so its models "
                f"cannot be listed — and every call this platform makes to "
                f"{vendor.label} is failing for the same reason. Check "
                f"{vendor.key_field.upper()}."
            )
        else:
            reason = (
                f"{vendor.label}'s model list could not be fetched "
                f"({type(exc).__name__}). You can still type a model id."
            )
        logger.warning("Could not list %s models: %s: %s", vendor_key, type(exc).__name__, exc)
        models = []

    _CACHE[vendor_key] = _Cached(models=list(models), reason=reason)
    return list(models), reason


def with_current(
    models: list[dict[str, Any]], *current: str | None
) -> list[dict[str, Any]]:
    """The list, guaranteed to contain the ids currently in use.

    A model that is pinned or set in the environment but absent from the
    vendor's listing — deprecated, or scoped to another account — must still
    appear, or the dropdown would silently drop the value the platform is
    actually using and the first save would change the model by accident.
    """
    known = {m["id"] for m in models}
    extra = [
        {"id": value, "label": f"{value} (in use, not listed)"}
        for value in dict.fromkeys(str(c).strip() for c in current if str(c or "").strip())
        if value not in known
    ]
    return extra + models
