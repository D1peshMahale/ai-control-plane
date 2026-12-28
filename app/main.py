import uuid
from pathlib import Path
from fastapi import FastAPI, Request
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from app.config import get_settings
from app.routes import admin_router, router

settings = get_settings()

app = FastAPI(title="DHM Intelligence — AI Control Plane", version="0.7.0")


@app.middleware("http")
async def request_trace_and_size_guard(request: Request, call_next):
    # Attach a consistent trace_id across logs, responses, and audits
    trace_id = request.headers.get("x-request-id") or uuid.uuid4().hex
    request.state.trace_id = trace_id

    max_bytes = get_settings().max_request_bytes
    if max_bytes > 0 and request.method in ("POST", "PUT", "PATCH"):
        content_len = request.headers.get("content-length")
        if content_len and content_len.isdigit() and int(content_len) > max_bytes:
            return JSONResponse(
                status_code=413,
                content={"detail": f"Request payload too large (max {max_bytes} bytes)"},
                headers={"X-Request-Id": trace_id},
            )
        # Stream-count body bytes so spoofed/missing Content-Length cannot OOM the worker
        chunks: list[bytes] = []
        total = 0
        async for chunk in request.stream():
            total += len(chunk)
            if total > max_bytes:
                return JSONResponse(
                    status_code=413,
                    content={"detail": f"Request payload too large (max {max_bytes} bytes)"},
                    headers={"X-Request-Id": trace_id},
                )
            chunks.append(chunk)
        request._body = b"".join(chunks)

    response = await call_next(request)
    response.headers["X-Request-Id"] = trace_id
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        "script-src 'self' 'unsafe-inline'; "
        "style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; "
        "font-src 'self'; "
        "connect-src 'self'; "
        "frame-ancestors 'none'; "
        "base-uri 'self'; "
        "form-action 'self'"
    )
    return response


app.include_router(admin_router)
app.include_router(router)

app.mount("/dashboard", StaticFiles(directory="web/dashboard", html=True), name="dashboard")

LANDING_PAGE = Path("web/landing/index.html")


@app.get("/", include_in_schema=False)
async def root():
    if LANDING_PAGE.exists():
        return FileResponse(LANDING_PAGE)
    return {
        "service": "DHM Intelligence",
        "docs": "/docs",
        "health": "/health",
        "dashboard": "/dashboard/",
    }


@app.get("/api")
async def api_info():
    return {
        "service": "DHM Intelligence",
        "version": "0.7.0",
        "docs": "/docs",
        "health": "/health",
        "dashboard": "/dashboard/",
        "instruction": f"Set your client base_url to http://localhost:{settings.port} and add X-Workspace-Id header.",
    }
