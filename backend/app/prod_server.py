"""Single-container production ASGI entrypoint serving both the React SPA and FastAPI API.

Used by the root production Dockerfile when deploying to single-container platforms
such as Titan PaaS. Existing FastAPI behavior (`app.main:app`) and local multi-service
Docker Compose (`frontend/nginx.conf` -> `scanner:8000`) remain completely unchanged.
"""

from __future__ import annotations

from functools import lru_cache
import logging
import mimetypes
import os
from pathlib import Path
import tempfile
from typing import Any

from fastapi.responses import FileResponse, JSONResponse, Response

from app.config import Settings, get_settings
from app.main import create_app

logger = logging.getLogger(__name__)

# Minimal slim containers can ship sparse mime.types; register web asset MIME types explicitly.
mimetypes.add_type("application/javascript", ".js")
mimetypes.add_type("application/javascript", ".mjs")
mimetypes.add_type("text/css", ".css")
mimetypes.add_type("image/svg+xml", ".svg")
mimetypes.add_type("application/json", ".json")
mimetypes.add_type("font/woff2", ".woff2")
mimetypes.add_type("font/woff", ".woff")

_STATIC_ASSET_EXTENSIONS = {
    ".js",
    ".mjs",
    ".css",
    ".map",
    ".json",
    ".svg",
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".webp",
    ".ico",
    ".woff",
    ".woff2",
    ".ttf",
    ".txt",
    ".xml",
}

_SECURITY_HEADERS: dict[str, str] = {
    "Content-Security-Policy": (
        "default-src 'self'; "
        "script-src 'self'; "
        "style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; "
        "font-src 'self' data:; "
        "connect-src 'self'; "
        "frame-ancestors 'none'; "
        "base-uri 'self'"
    ),
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
}


def _ensure_writable_data_dir(settings: Settings) -> Settings:
    """Ensure DATA_DIR is writable (falls back cleanly to /tmp/sentinel-data on --read-only rootfs)."""
    candidate = Path(settings.DATA_DIR)
    try:
        candidate.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(dir=candidate, prefix=".write-check-", delete=True):
            pass
        return settings
    except OSError as exc:
        fallback = Path(tempfile.gettempdir()) / "sentinel-data"
        fallback.mkdir(parents=True, exist_ok=True)
        logger.warning(
            "Configured DATA_DIR '%s' is not writable (%s); using ephemeral fallback '%s'.",
            candidate,
            exc,
            fallback,
        )
        return settings.model_copy(update={"DATA_DIR": str(fallback)})


def _strip_api_prefix(scope: dict[str, Any]) -> dict[str, Any]:
    """Return an updated ASGI scope with leading '/api' stripped cleanly."""
    path: str = scope.get("path") or "/"
    stripped_path = path[4:] if path.startswith("/api") else path
    if not stripped_path:
        stripped_path = "/"

    new_scope = dict(scope)
    new_scope["path"] = stripped_path

    raw_path = scope.get("raw_path")
    if isinstance(raw_path, bytes) and raw_path.startswith(b"/api"):
        new_raw = raw_path[4:]
        new_scope["raw_path"] = new_raw if new_raw else b"/"
    return new_scope


@lru_cache(maxsize=8)
def _frontend_static_dir_default() -> Path:
    env_dir = os.environ.get("SENTINEL_STATIC_DIR", "").strip()
    if env_dir:
        return Path(env_dir)
    # Default in container image is /app/static; fallback to local build for dev testing
    container_static = Path("/app/static")
    if container_static.is_dir():
        return container_static
    return Path(__file__).resolve().parents[2] / "frontend" / "dist"


class SentinelProductionASGI:
    """ASGI wrapper serving compiled React SPA + proxying '/api/*' directly into FastAPI."""

    def __init__(
        self,
        settings: Settings | None = None,
        static_dir: Path | str | None = None,
    ) -> None:
        base_settings = settings or get_settings()
        self.settings = _ensure_writable_data_dir(base_settings)
        self.backend_app = create_app(self.settings)
        self.static_root = Path(static_dir or _frontend_static_dir_default()).resolve()

    def _resolve_static_file(self, rel_path: str) -> tuple[Path | None, bool]:
        """Resolve a request path under static_root safely.

        Returns (file_path_or_none, is_missing_asset).
        """
        if not self.static_root.is_dir():
            return None, False

        cleaned = rel_path.lstrip("/")
        if not cleaned:
            idx = (self.static_root / "index.html").resolve()
            return (idx, False) if idx.is_file() else (None, False)

        # Reject path traversal or backslashes explicitly
        if "\\" in cleaned or any(part == ".." for part in cleaned.split("/")):
            return None, True

        candidate = (self.static_root / cleaned).resolve()
        if candidate != self.static_root and self.static_root not in candidate.parents:
            return None, True

        if candidate.is_file():
            return candidate, False

        # Never fall back missing static assets (.js, .css, /assets/*) to index.html
        if cleaned.startswith("assets/") or Path(cleaned).suffix.lower() in _STATIC_ASSET_EXTENSIONS:
            return None, True

        idx = (self.static_root / "index.html").resolve()
        return (idx, False) if idx.is_file() else (None, False)

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        scope_type = scope.get("type")

        if scope_type == "lifespan":
            await self.backend_app(scope, receive, send)
            return

        if scope_type != "http":
            await self.backend_app(scope, receive, send)
            return

        path = scope.get("path") or "/"
        if path == "/api" or path.startswith("/api/"):
            await self.backend_app(_strip_api_prefix(scope), receive, send)
            return

        if path == "/health":
            await self.backend_app(scope, receive, send)
            return

        method = (scope.get("method") or "GET").upper()
        if method not in {"GET", "HEAD"}:
            resp = JSONResponse({"detail": "Method not allowed"}, status_code=405)
            await resp(scope, receive, send)
            return

        target, is_missing_asset = self._resolve_static_file(path)
        if target is None:
            if is_missing_asset:
                resp = JSONResponse({"detail": "Static asset not found"}, status_code=404, headers=_SECURITY_HEADERS)
            else:
                resp = JSONResponse(
                    {
                        "detail": "Frontend static bundle not found. Build frontend or set SENTINEL_STATIC_DIR.",
                        "api_base": "/api",
                        "health": "/health",
                    },
                    status_code=404,
                    headers=_SECURITY_HEADERS,
                )
            await resp(scope, receive, send)
            return

        headers = dict(_SECURITY_HEADERS)
        if target.name == "index.html":
            headers["Cache-Control"] = "no-cache"
        elif "assets" in target.relative_to(self.static_root).parts:
            headers["Cache-Control"] = "public, max-age=31536000, immutable"
        else:
            headers["Cache-Control"] = "public, max-age=3600"

        media_type, _ = mimetypes.guess_type(str(target))
        if method == "HEAD":
            resp_head = Response(
                content=b"",
                status_code=200,
                media_type=media_type or "application/octet-stream",
                headers={**headers, "Content-Length": str(target.stat().st_size)},
            )
            await resp_head(scope, receive, send)
            return

        file_resp = FileResponse(
            path=target,
            media_type=media_type or "application/octet-stream",
            headers=headers,
        )
        await file_resp(scope, receive, send)


def create_prod_app(
    settings: Settings | None = None,
    static_dir: Path | str | None = None,
) -> SentinelProductionASGI:
    """Create the production ASGI application serving UI + '/api' backend."""
    return SentinelProductionASGI(settings=settings, static_dir=static_dir)


app = create_prod_app()
