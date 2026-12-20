"""Tests for single-container production ASGI wrapper serving SPA + FastAPI API."""

from __future__ import annotations

from pathlib import Path
import pytest
import httpx

from app.config import Settings
from app.engine.scanner import ScanResult
from app.prod_server import create_prod_app


@pytest.fixture
def static_bundle(tmp_path: Path) -> Path:
    static_dir = tmp_path / "static"
    assets_dir = static_dir / "assets"
    assets_dir.mkdir(parents=True)
    (static_dir / "index.html").write_text(
        '<!doctype html><html><head><title>SentinelAPI</title></head><body><div id="root"></div></body></html>',
        encoding="utf-8",
    )
    (assets_dir / "index-test.js").write_text("console.log('sentinel');", encoding="utf-8")
    (assets_dir / "index-test.css").write_text("body { margin: 0; }", encoding="utf-8")
    return static_dir


@pytest.fixture
async def prod_client(tmp_path: Path, static_bundle: Path):
    data_dir = tmp_path / "data"
    settings = Settings(
        DATA_DIR=str(data_dir),
        ALLOWED_HOSTS=["api.example.com"],
        SENTINEL_API_KEY="prod-secret-key",
        CORS_ORIGINS=[],
    )
    prod = create_prod_app(settings=settings, static_dir=static_bundle)
    async with prod.backend_app.router.lifespan_context(prod.backend_app):
        transport = httpx.ASGITransport(app=prod)
        async with httpx.AsyncClient(transport=transport, base_url="http://prod.local") as client:
            yield client, prod


@pytest.mark.asyncio
async def test_spa_routes_assets_and_security_headers(prod_client) -> None:
    client, _ = prod_client

    r_root = await client.get("/")
    assert r_root.status_code == 200
    assert "text/html" in r_root.headers["content-type"]
    assert "<title>SentinelAPI</title>" in r_root.text
    assert r_root.headers["x-content-type-options"] == "nosniff"
    assert r_root.headers["referrer-policy"] == "no-referrer"
    assert "default-src 'self'" in r_root.headers["content-security-policy"]
    assert r_root.headers["cache-control"] == "no-cache"

    # React Router deep links must serve index.html
    for spa_route in ("/history", "/scans/new", "/scans/abc-123", "/scans/abc-123/live"):
        r_spa = await client.get(spa_route)
        assert r_spa.status_code == 200
        assert "<title>SentinelAPI</title>" in r_spa.text

    # Fingerprinted assets keep JS/CSS MIME types and immutable caching
    r_js = await client.get("/assets/index-test.js")
    assert r_js.status_code == 200
    assert "javascript" in r_js.headers["content-type"]
    assert "immutable" in r_js.headers["cache-control"]

    r_css = await client.get("/assets/index-test.css")
    assert r_css.status_code == 200
    assert "text/css" in r_css.headers["content-type"]

    # Missing assets return 404 JSON rather than index.html
    r_missing = await client.get("/assets/missing.js")
    assert r_missing.status_code == 404


@pytest.mark.asyncio
async def test_api_prefix_stripping_lifespan_and_api_key_enforcement(prod_client) -> None:
    client, prod = prod_client

    r_health_root = await client.get("/health")
    assert r_health_root.status_code == 200
    assert r_health_root.json() == {"status": "ok", "service": "sentinelapi"}

    r_health_api = await client.get("/api/health")
    assert r_health_api.status_code == 200
    assert r_health_api.json() == {"status": "ok", "service": "sentinelapi"}

    r_scope = await client.get("/api/scope")
    assert r_scope.status_code == 200
    assert r_scope.json() == {"allowed_hosts": ["api.example.com"]}

    # Verify lifespan initialized ScanStore & ScanManager and SENTINEL_API_KEY is enforced
    r_unauth = await client.get("/api/scans")
    assert r_unauth.status_code == 401

    r_auth = await client.get("/api/scans", headers={"X-API-Key": "prod-secret-key"})
    assert r_auth.status_code == 200
    assert r_auth.json() == []

    async def fake_runner(cfg, on_progress, settings, scan_id):
        return ScanResult(findings=[], summary={"total_findings": 0, "by_severity": {}})

    prod.backend_app.state.scan_manager.runner = fake_runner
    r_post = await client.post(
        "/api/scans",
        headers={"X-API-Key": "prod-secret-key"},
        json={
            "spec_inline": {"openapi": "3.0.0", "paths": {}},
            "base_url": "https://api.example.com",
            "identities": [{"name": "u1", "role": "user", "username": "u1", "password": "pw"}],
        },
    )
    assert r_post.status_code == 202
    assert "scan_id" in r_post.json()


@pytest.mark.asyncio
async def test_path_traversal_and_readonly_data_dir_fallback(prod_client, monkeypatch) -> None:
    client, prod = prod_client
    # Client-normalized traversal never exposes /etc/passwd
    r = await client.get("/../../etc/passwd")
    assert "root:" not in r.text

    # Direct ASGI scope traversal (bypassing URL client normalization) must return 404
    captured: list[dict] = []

    async def receive():
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(msg):
        captured.append(msg)

    await prod(
        {
            "type": "http",
            "method": "GET",
            "path": "/../../etc/passwd",
            "headers": [],
        },
        receive,
        send,
    )
    assert captured[0]["status"] == 404

    # Simulate read-only DATA_DIR failure -> fallback to /tmp/sentinel-data
    from app.prod_server import _ensure_writable_data_dir

    orig_mkdir = Path.mkdir

    def fail_ro_mkdir(self: Path, *args, **kwargs):
        if str(self) == "/nonexistent-ro/data":
            raise PermissionError("Read-only file system")
        return orig_mkdir(self, *args, **kwargs)

    monkeypatch.setattr(Path, "mkdir", fail_ro_mkdir)
    ro_settings = Settings(DATA_DIR="/nonexistent-ro/data")
    adjusted = _ensure_writable_data_dir(ro_settings)
    assert adjusted.DATA_DIR.endswith("sentinel-data")
