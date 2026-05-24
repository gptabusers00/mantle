"""FastAPI entry point.

Serves the API under /api and the single-page UI under /.
"""

from __future__ import annotations

import logging

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from backend.app.api.routes import router
from backend.app.config import FRONTEND_DIR, SETTINGS


logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(name)s %(message)s",
)

app = FastAPI(
    title="MantleAudit",
    description=(
        "AI-assisted smart contract audit + gas optimizer, specialized for "
        "the Mantle network."
    ),
    version="0.1.0",
)

# Permissive CORS for local development — the API is intended to be hit from
# the same origin the UI is served from, but allowing localhost variants makes
# split-frontend setups painless.
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(router)


if FRONTEND_DIR.exists():
    # Serve static assets (CSS, JS) under /static so they don't collide with
    # the SPA root.
    app.mount(
        "/static",
        StaticFiles(directory=str(FRONTEND_DIR), html=False),
        name="static",
    )

    @app.get("/", response_class=HTMLResponse)
    def root_index():
        index = FRONTEND_DIR / "index.html"
        if not index.exists():
            return HTMLResponse(
                "<h1>MantleAudit</h1><p>Frontend not built yet.</p>",
                status_code=200,
            )
        return FileResponse(str(index))

    # Convenience: serve frontend files at the root too, so /app.js works.
    @app.get("/app.js")
    def app_js():
        return FileResponse(str(FRONTEND_DIR / "app.js"))

    @app.get("/styles.css")
    def styles_css():
        return FileResponse(str(FRONTEND_DIR / "styles.css"))


@app.get("/api")
def api_root():
    return JSONResponse(
        {
            "name": "MantleAudit",
            "version": app.version,
            "mode": SETTINGS.mode,
            "llm_configured": SETTINGS.llm_configured,
            "endpoints": [
                "/api/health",
                "/api/samples",
                "/api/sample/{name}",
                "/api/analyze",
            ],
        }
    )
