"""FastAPI application. `make api` serves it, with the dashboard, on http://127.0.0.1:8000."""

from collections.abc import Awaitable, Callable
from pathlib import Path

from fastapi import FastAPI, Request, Response
from fastapi.responses import PlainTextResponse
from fastapi.staticfiles import StaticFiles
from starlette.middleware.trustedhost import TrustedHostMiddleware

from soc_copilot.api.routes import LOCAL_HOSTS, build_router
from soc_copilot.api.store import ROOT, Store
from soc_copilot.llm.provider import Provider, provider_from_environment

DASHBOARD = ROOT / "ui" / "dist"
# Log text is untrusted. Even if it were rendered as HTML, it could load and run nothing.
HEADERS = {
    "Content-Security-Policy": "default-src 'self'; object-src 'none'; base-uri 'none';"
    " form-action 'none'; frame-ancestors 'none'",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
}


def create_app(
    store: Store | None = None,
    provider: Provider | None = None,
    dashboard: Path = DASHBOARD,
) -> FastAPI:
    """The whole application. Without a store, it loads the results of the last `make eval`."""
    if store is None:
        store, provider = Store.from_files(), provider_from_environment()
    # The interactive documentation would load scripts from the internet.
    app = FastAPI(title="SOC Copilot", docs_url=None, redoc_url=None, openapi_url="/openapi.json")
    # Without this check, a website could reach the API by pointing its own name to 127.0.0.1.
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=list(LOCAL_HOSTS))

    @app.middleware("http")
    async def add_headers(
        request: Request, call_next: Callable[[Request], Awaitable[Response]]
    ) -> Response:
        response = await call_next(request)
        response.headers.update(HEADERS)
        return response

    app.include_router(build_router(store, provider))
    if dashboard.is_dir():
        app.mount("/", StaticFiles(directory=dashboard, html=True))
    else:

        @app.get("/", include_in_schema=False)
        def not_built() -> PlainTextResponse:
            return PlainTextResponse("The API runs. Build the dashboard with `make ui`.\n")

    return app
