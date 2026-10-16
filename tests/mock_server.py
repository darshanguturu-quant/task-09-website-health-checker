"""Mock HTTP server for offline testing, demos, and evaluation matrix."""

from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager
import threading
import time
from typing import AsyncGenerator
from aiohttp import web


def create_mock_app() -> web.Application:
    """Create a configured aiohttp web application with test scenarios."""
    app = web.Application()

    async def handle_healthy(request: web.Request) -> web.Response:
        headers = {
            "Content-Type": "text/html; charset=utf-8",
            "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
            "Content-Security-Policy": "default-src 'self'",
            "X-Frame-Options": "DENY",
            "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "strict-origin-when-cross-origin",
        }
        return web.Response(
            text="<!DOCTYPE html><html><head><title>Healthy App</title></head><body><h1>Healthy Web App</h1><p>Operational</p></body></html>",
            headers=headers,
            status=200,
        )

    async def handle_spa(request: web.Request) -> web.Response:
        headers = {"Content-Type": "text/html; charset=utf-8"}
        # Includes a client-side syntax error causing uncaught exception and failed hydration
        return web.Response(
            text="""<!DOCTYPE html>
            <html>
                <head>
                    <title>SPA Incident</title>
                    <script type="module" src="/assets/index.js"></script>
                    <script>
                        window.addEventListener("DOMContentLoaded", () => {
                            throw new Error("ClientHydrationCrash: Invariant violation: Element type is invalid");
                        });
                    </script>
                </head>
                <body><div id="root"></div></body>
            </html>""",
            headers=headers,
            status=200,
        )

    async def handle_spa_blank(request: web.Request) -> web.Response:
        headers = {"Content-Type": "text/html; charset=utf-8"}
        return web.Response(
            text="""<!DOCTYPE html><html><head><title>Empty SPA</title></head><body><div id="root"></div></body></html>""",
            headers=headers,
            status=200,
        )

    async def handle_missing_headers(request: web.Request) -> web.Response:
        return web.Response(
            text="<!DOCTYPE html><html><body><h1>No Security Headers</h1></body></html>",
            content_type="text/html",
            status=200,
        )

    async def handle_slow(request: web.Request) -> web.Response:
        await asyncio.sleep(0.3)
        return web.Response(text="Slow response ok", status=200)

    async def handle_500(request: web.Request) -> web.Response:
        return web.Response(text="Internal Server Error: Database pool exhausted", status=500)

    async def handle_502(request: web.Request) -> web.Response:
        return web.Response(text="Bad Gateway: Upstream process unreachable", status=502)

    async def handle_404(request: web.Request) -> web.Response:
        return web.Response(text="Resource Not Found", status=404)

    async def handle_redirect_chain(request: web.Request) -> web.Response:
        raise web.HTTPFound("/redirect-step2")

    async def handle_redirect_step2(request: web.Request) -> web.Response:
        raise web.HTTPFound("/healthy")

    async def handle_redirect_loop(request: web.Request) -> web.Response:
        raise web.HTTPFound("/redirect-loop")

    app.router.add_get("/", handle_healthy)
    app.router.add_get("/healthy", handle_healthy)
    app.router.add_get("/spa", handle_spa)
    app.router.add_get("/spa-blank", handle_spa_blank)
    app.router.add_get("/missing-headers", handle_missing_headers)
    app.router.add_get("/slow", handle_slow)
    app.router.add_get("/error-500", handle_500)
    app.router.add_get("/error-502", handle_502)
    app.router.add_get("/error-404", handle_404)
    app.router.add_get("/redirect-chain", handle_redirect_chain)
    app.router.add_get("/redirect-step2", handle_redirect_step2)
    app.router.add_get("/redirect-loop", handle_redirect_loop)

    return app


@asynccontextmanager
async def run_mock_server(host: str = "127.0.0.1", port: int = 0) -> AsyncGenerator[str, None]:
    """Context manager to spawn and tear down the mock test server."""
    app = create_mock_app()
    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, host=host, port=port)
    await site.start()
    
    server_port = site._server.sockets[0].getsockname()[1]
    base_url = f"http://{host}:{server_port}"
    try:
        yield base_url
    finally:
        await runner.cleanup()


class MockServer:
    """Thread-safe background mock HTTP server for synchronous tests and CLI demo."""

    def __init__(self, host: str = "127.0.0.1", port: int = 0):
        self.host = host
        self.port = port
        self.base_url = ""
        self._loop: asyncio.AbstractEventLoop | None = None
        self._thread: threading.Thread | None = None
        self._runner: web.AppRunner | None = None

    def start(self) -> str:
        """Start server in dedicated background thread."""
        started_event = threading.Event()

        def _run():
            self._loop = asyncio.new_event_loop()
            asyncio.set_event_loop(self._loop)

            app = create_mock_app()
            self._runner = web.AppRunner(app)
            self._loop.run_until_complete(self._runner.setup())
            site = web.TCPSite(self._runner, host=self.host, port=self.port)
            self._loop.run_until_complete(site.start())

            actual_port = site._server.sockets[0].getsockname()[1]
            self.port = actual_port
            self.base_url = f"http://{self.host}:{actual_port}"
            started_event.set()

            self._loop.run_forever()

        self._thread = threading.Thread(target=_run, daemon=True)
        self._thread.start()
        started_event.wait(timeout=5.0)
        return self.base_url

    def stop(self) -> None:
        """Stop background server gracefully."""
        if self._loop and self._runner:
            async def _cleanup():
                await self._runner.cleanup()

            asyncio.run_coroutine_threadsafe(_cleanup(), self._loop)
            self._loop.call_soon_threadsafe(self._loop.stop)
            if self._thread:
                self._thread.join(timeout=3.0)
