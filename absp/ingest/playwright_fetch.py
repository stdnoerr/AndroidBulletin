"""Headless-Chromium fetch helper for JS-rendered vendor bulletin pages.

Qualcomm and Arm Mali bulletins ship as React/JS SPAs — the static HTML
returned by httpx contains no CVE data; the page hydrates client-side. This
module wraps Playwright's chromium-headless-shell to render the page and dump
the post-hydration HTML for the parsers to consume.

Used opt-in: ``absp ingest`` calls ``fetch_rendered`` only for streams that
require JS. Most paths still use the cheap httpx client.
"""
from __future__ import annotations

import logging
from pathlib import Path

log = logging.getLogger(__name__)


def fetch_rendered(url: str, *, wait_selector: str | None = None,
                   timeout_ms: int = 60_000,
                   wait_until: str = "domcontentloaded") -> bytes | None:
    """Return the rendered HTML of ``url`` after the page hydrates.

    ``wait_until`` — one of ``load``, ``domcontentloaded``, ``networkidle``.
    Default ``domcontentloaded`` works for most React/Vue SPAs without waiting
    for chatty analytics requests that never settle.
    """
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        log.error("playwright not installed (pip install playwright; playwright install chromium)")
        return None

    try:
        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True)
            try:
                page = browser.new_page()
                page.set_default_timeout(timeout_ms)
                page.goto(url, wait_until=wait_until)
                if wait_selector:
                    try:
                        page.wait_for_selector(wait_selector, timeout=timeout_ms)
                    except Exception as e:  # noqa: BLE001
                        log.warning("selector %s not seen for %s: %s", wait_selector, url, e)
                else:
                    # Give the SPA a moment to hydrate after DOMContentLoaded.
                    page.wait_for_timeout(2000)
                return page.content().encode("utf-8")
            finally:
                browser.close()
    except Exception as e:  # noqa: BLE001
        log.error("playwright fetch failed for %s: %s", url, e)
        return None
