from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles
from app.config import get_settings
from app.routes import admin_router, router

settings = get_settings()

app = FastAPI(title="DHM Intelligence — AI Control Plane", version="0.3.0")
app.include_router(admin_router)
app.include_router(router)

app.mount("/dashboard", StaticFiles(directory="web/dashboard", html=True), name="dashboard")


@app.get("/")
async def root():
    return {
        "service": "DHM Intelligence",
        "docs": "/docs",
        "health": "/health",
        "dashboard": "/dashboard/",
        "instruction": f"Set your client base_url to http://localhost:{settings.port} and add X-Workspace-Id header.",
    }
