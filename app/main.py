from pathlib import Path
from fastapi import FastAPI, Request
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from app.config import get_settings
from app.routes import admin_router, router

settings = get_settings()

app = FastAPI(title="DHM Intelligence — AI Control Plane", version="0.4.0")


@app.middleware("http")
async def enforce_max_request_size(request: Request, call_next):
    max_bytes = get_settings().max_request_bytes
    if max_bytes > 0 and request.method in ("POST", "PUT", "PATCH"):
        content_len = request.headers.get("content-length")
        if content_len and content_len.isdigit() and int(content_len) > max_bytes:
            return JSONResponse(
                status_code=413,
                content={"detail": f"Request payload too large (max {max_bytes} bytes)"},
            )
        body = await request.body()
        if len(body) > max_bytes:
            return JSONResponse(
                status_code=413,
                content={"detail": f"Request payload too large (max {max_bytes} bytes)"},
            )
    return await call_next(request)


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
        "docs": "/docs",
        "health": "/health",
        "dashboard": "/dashboard/",
        "instruction": f"Set your client base_url to http://localhost:{settings.port} and add X-Workspace-Id header.",
    }
