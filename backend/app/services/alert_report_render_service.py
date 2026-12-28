"""
Render the alert report document to HTML, and to PDF.

Split from `alert_report_document_service` so the document model can be built,
tested and served as JSON without importing a template engine or a PDF
library — the preview page consumes the model, and this module exists only to
put it on paper.

WeasyPrint is the same engine the per-investigation SOC PDF already uses, so
there is one PDF stack in this codebase rather than two.
"""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any

from app.services.alert_report_document_service import VERDICT_COLORS

logger = logging.getLogger(__name__)

_TEMPLATES_DIR = str(Path(__file__).resolve().parent.parent / "templates")

#: Inline markdown that the narrative and the gap lists carry — bold, code
#: spans, links. Rendered rather than printed raw, because `**SUSPICIOUS**`
#: in a board document looks like a typo.
_MD_EXTENSIONS = ("table", "strikethrough")


def _markdown_renderer():
    """A configured markdown-it, or None if the library is unavailable.

    `None` rather than raising: a report with its markdown shown as plain text
    is still a report, and failing the export because a formatter is missing
    would be the wrong trade.
    """
    try:
        from markdown_it import MarkdownIt
    except Exception as exc:  # noqa: BLE001
        logger.warning("markdown-it unavailable, rendering narrative as plain text: %s", exc)
        return None
    md = MarkdownIt("commonmark", {"html": False, "linkify": False})
    md.enable("table")
    md.enable("strikethrough")
    return md


def _escape(text: str) -> str:
    return (
        str(text)
        .replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
    )


def render_html(document: dict[str, Any]) -> str:
    """The document as a standalone HTML page, ready for WeasyPrint.

    `html=False` on the markdown renderer and autoescape on the template are
    both deliberate: the narrative is model output over attacker-controllable
    log text, so a log line containing `<script>` must reach the page as
    characters. The markdown filter is the one place HTML is emitted, and it
    emits only what CommonMark produces from escaped input.
    """
    from jinja2 import Environment, FileSystemLoader, select_autoescape
    from markupsafe import Markup

    md = _markdown_renderer()

    def md_filter(value: Any) -> Markup:
        text = str(value or "")
        if not text.strip():
            return Markup("")
        if md is None:
            return Markup(f"<p>{_escape(text)}</p>")
        return Markup(md.render(text))

    def md_inline_filter(value: Any) -> Markup:
        text = str(value or "")
        if not text.strip():
            return Markup("")
        if md is None:
            return Markup(_escape(text))
        return Markup(md.renderInline(text))

    env = Environment(
        loader=FileSystemLoader(_TEMPLATES_DIR),
        autoescape=select_autoescape(["html"]),
    )
    env.filters["md"] = md_filter
    env.filters["md_inline"] = md_inline_filter
    template = env.get_template("alert_report.html")
    return template.render(
        doc=document,
        verdict_color=lambda value: VERDICT_COLORS.get(str(value or "").lower(), "#64748b"),
    )


def render_pdf(document: dict[str, Any]) -> bytes:
    """The document as PDF bytes.

    Raises rather than returning empty bytes when WeasyPrint is missing or the
    render fails: a zero-byte download that the browser reports as a corrupt
    file is worse than an error the API can state.
    """
    html = render_html(document)
    from weasyprint import HTML

    return HTML(string=html).write_pdf()


def filename_for(document: dict[str, Any]) -> str:
    """A filename a person can find again: audience, host, date.

    Built from the header rather than from the run id alone — somebody with
    four of these in a downloads folder needs to tell them apart.
    """
    header = document.get("header") or {}
    parts = [
        "security-brief" if document.get("audience") == "board" else "alert-report",
        str(header.get("host") or "unknown-host"),
        (str(header.get("event_time") or "")[:10] or "undated"),
    ]
    stem = "-".join(parts)
    safe = "".join(ch if (ch.isalnum() or ch in "-_.") else "-" for ch in stem)
    return f"{safe.strip('-').lower()}.pdf"
