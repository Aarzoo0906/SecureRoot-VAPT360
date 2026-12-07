"""Render a report context to HTML (Jinja2) and PDF (WeasyPrint) - Day 25.

* Autoescaping is on for every template and `StrictUndefined` turns a typo
  into an error instead of a silently empty field. No template marks context
  data `|safe`; only the stylesheet shipped in this package is inlined raw.
* WeasyPrint gets a URL fetcher that refuses every URL (http, https, file,
  data...). Rendering therefore cannot touch the network or the filesystem,
  whatever a scanner or analyst managed to put into the text.
* The PDF is produced in memory (`write_pdf()` returns bytes): no temporary
  file is created, so there is nothing to clean up or leak.
* WeasyPrint is imported lazily. A host without its native libraries (Pango)
  still runs the API; report generation answers 503 instead.
"""
from __future__ import annotations

import logging
import os
from datetime import datetime
from functools import lru_cache
from pathlib import Path
from typing import Any

from jinja2 import Environment, FileSystemLoader, StrictUndefined, select_autoescape
from markupsafe import Markup

from app.core.config import get_settings

log = logging.getLogger("vapt360.reports")
TEMPLATE_DIR = Path(__file__).resolve().parent / "templates"


class RendererUnavailable(RuntimeError):
    """WeasyPrint or its native libraries are not installed on this host."""


class ExternalResourceBlocked(ValueError):
    pass


def deny_all_urls(url: str, *args: Any, **kwargs: Any):
    """WeasyPrint url_fetcher: nothing is ever fetched."""
    raise ExternalResourceBlocked("external resources are disabled in reports")


def _fmt_dt(value: str | None, with_time: bool = True) -> str:
    if not value:
        return ""
    dt = datetime.fromisoformat(value)
    return dt.strftime("%d %b %Y %H:%M UTC") if with_time else dt.strftime("%d %b %Y")


@lru_cache(maxsize=1)
def _env() -> Environment:
    env = Environment(
        loader=FileSystemLoader(str(TEMPLATE_DIR)),
        autoescape=select_autoescape(enabled_extensions=("html", "j2"), default=True),
        undefined=StrictUndefined,
        trim_blocks=True,
        lstrip_blocks=True,
    )
    env.filters["dt"] = _fmt_dt
    env.filters["date"] = lambda v: _fmt_dt(v, with_time=False)
    return env


@lru_cache(maxsize=1)
def _stylesheet() -> Markup:
    # Our own static file, not data: the only content inlined without escaping.
    return Markup((TEMPLATE_DIR / "report.css").read_text(encoding="utf-8"))


def render_html(context: dict[str, Any], template: str = "report.html.j2") -> str:
    """`template` is one of this package's own files (Phase 3 adds image_report.html.j2); never a caller value."""
    if template not in ("report.html.j2", "image_report.html.j2"):
        raise ValueError("unknown report template")
    return _env().get_template(template).render(**context, stylesheet=_stylesheet())


def _weasyprint():
    settings = get_settings()
    if settings.pdf_native_library_dir and os.name == "nt":
        # Operator-set location of Pango & co. (e.g. C:\msys64\mingw64\bin).
        os.environ.setdefault("WEASYPRINT_DLL_DIRECTORIES", settings.pdf_native_library_dir)
    try:
        import weasyprint  # noqa: PLC0415 - lazy on purpose
    except (ImportError, OSError) as exc:
        log.error("PDF renderer unavailable: %s", type(exc).__name__)
        raise RendererUnavailable("PDF rendering is not available on this server") from None
    return weasyprint


def renderer_available() -> bool:
    try:
        _weasyprint()
        return True
    except RendererUnavailable:
        return False


def render_pdf(html: str) -> bytes:
    weasyprint = _weasyprint()
    document = weasyprint.HTML(string=html, base_url=None, url_fetcher=deny_all_urls)
    return document.write_pdf()
