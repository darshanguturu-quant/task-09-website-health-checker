"""Tier 2: Selective Playwright Headless Browser Engine."""

import asyncio
from pathlib import Path
import time
from typing import Optional, Tuple
from playwright.async_api import async_playwright, Browser, Page, Error as PlaywrightError

from src.models.probes import BrowserResult, ConsoleMessage, FailedRequest, HTTPResult, ProbeStatus
from src.config import settings


class BrowserChecker:
    """Manages selective headless browser execution, DOM hydration validation, and console inspection."""

    def __init__(self):
        pass

    @staticmethod
    def should_escalate(http_result: HTTPResult, force_browser: bool = False) -> Tuple[bool, Optional[str]]:
        """Determine whether Tier 2 browser escalation is warranted based on Tier 1 findings."""
        if force_browser:
            return True, "Forced browser escalation via user request"

        is_spa = getattr(http_result, "is_spa", False) or getattr(http_result, "spa_detected", False)
        if is_spa:
            marker = http_result.spa_markers[0] if getattr(http_result, "spa_markers", None) else "Generic SPA"
            return True, f"Single-Page Application signature detected: {marker}"

        if http_result.status_code and http_result.status_code >= 400:
            return True, f"HTTP error status code encountered: {http_result.status_code}"

        if http_result.redirect_chain and len(http_result.redirect_chain) > 3:
            return True, f"Excessive redirect chain detected ({len(http_result.redirect_chain)} hops)"

        if http_result.ttfb_ms and http_result.ttfb_ms > 2000.0:
            return True, f"High Time-To-First-Byte latency detected ({http_result.ttfb_ms:.1f}ms)"

        return False, None

    async def check(
        self,
        url: str,
        reason: Optional[str] = None,
        timeout_ms: int = 12000,
        screenshot_dir: Optional[Path] = None,
    ) -> BrowserResult:
        """Run headless browser inspection on target URL with event listeners."""
        start_time = time.perf_counter()
        console_msgs: list[ConsoleMessage] = []
        uncaught_exceptions: list[str] = []
        failed_requests: list[FailedRequest] = []
        page_title: Optional[str] = None
        interactive_count = 0
        dom_hydrated = True
        screenshot_path: Optional[str] = None

        try:
            async with async_playwright() as p:
                browser: Browser = await p.chromium.launch(
                    headless=True,
                    args=["--no-sandbox", "--disable-dev-shm-usage", "--disable-gpu"]
                )
                context = await browser.new_context(
                    viewport={"width": 1280, "height": 800},
                    user_agent=settings.user_agent,
                    ignore_https_errors=True,
                )
                page: Page = await context.new_page()

                # Event Listeners
                page.on("console", lambda msg: console_msgs.append(ConsoleMessage(
                    level=msg.type,
                    text=msg.text,
                    location=f"{msg.location.get('url', '')}:{msg.location.get('lineNumber', '')}" if msg.location else None
                )))
                page.on("pageerror", lambda err: uncaught_exceptions.append(str(err)))
                page.on("requestfailed", lambda req: failed_requests.append(FailedRequest(
                    url=req.url,
                    method=req.method,
                    failure_text=str(getattr(req.failure, "error_text", req.failure)) if req.failure else "Unknown network failure",
                )))

                try:
                    await page.goto(url, wait_until="domcontentloaded", timeout=timeout_ms)
                    # Settle dynamic execution up to 2.5s
                    try:
                        await page.wait_for_load_state("networkidle", timeout=2500)
                    except PlaywrightError:
                        pass

                    page_title = await page.title()

                    # Interactive elements count
                    elements = await page.query_selector_all("a[href], button, input, select, textarea, [role='button']")
                    interactive_count = len(elements)

                    # Hydration inspection: check if common SPA root containers are empty
                    container = await page.query_selector("#root, #app, #__next, main, [data-reactroot], body > div")
                    if container:
                        inner_text = (await container.inner_text()).strip()
                        child_count = await container.evaluate("el => el.children.length")
                        if not inner_text and child_count == 0:
                            dom_hydrated = False

                    # If uncaught exceptions occurred, check if DOM rendered any content
                    if uncaught_exceptions:
                        body_text = (await page.inner_text("body")).strip()
                        if not body_text:
                            dom_hydrated = False

                    # Capture screenshot if errors occurred and directory is specified
                    if screenshot_dir and (uncaught_exceptions or not dom_hydrated or any(m.level == "error" for m in console_msgs)):
                        screenshot_dir = Path(screenshot_dir).resolve()
                        screenshot_dir.mkdir(parents=True, exist_ok=True)
                        dest = screenshot_dir / f"screenshot_{int(time.time())}.png"
                        await page.screenshot(path=str(dest), full_page=True)
                        screenshot_path = str(dest)

                finally:
                    await context.close()
                    await browser.close()

            duration_ms = round((time.perf_counter() - start_time) * 1000, 2)

            # Determine status
            error_msgs = [m for m in console_msgs if m.level == "error"]
            if uncaught_exceptions or not dom_hydrated:
                status = ProbeStatus.FAIL
            elif error_msgs or failed_requests:
                status = ProbeStatus.WARN
            else:
                status = ProbeStatus.PASS

            return BrowserResult(
                executed=True,
                reason_for_execution=reason,
                page_title=page_title,
                dom_hydrated=dom_hydrated,
                console_errors=error_msgs,
                uncaught_exceptions=uncaught_exceptions,
                failed_requests=failed_requests,
                screenshot_path=screenshot_path,
                interactive_elements_count=interactive_count,
                render_duration_ms=duration_ms,
                status=status,
                error=uncaught_exceptions[0] if uncaught_exceptions else None,
            )

        except Exception as e:
            duration_ms = round((time.perf_counter() - start_time) * 1000, 2)
            return BrowserResult(
                executed=True,
                reason_for_execution=reason,
                status=ProbeStatus.FAIL,
                error=f"Browser execution failed: {type(e).__name__} - {str(e)}",
                render_duration_ms=duration_ms,
            )
