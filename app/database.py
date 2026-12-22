from supabase import Client, create_client
from app.config import get_settings

settings = get_settings()

_supabase: Client | None = None


def get_supabase() -> Client:
    global _supabase
    if _supabase is None:
        key = settings.supabase_service_key or settings.supabase_key
        _supabase = create_client(settings.supabase_url, key)
    return _supabase


def log_request(entry: dict) -> None:
    if not settings.supabase_url:
        return
    sb = get_supabase()
    sb.table("request_logs").insert(entry).execute()


def get_workspace(workspace_id: str) -> dict | None:
    if not settings.supabase_url:
        return None
    sb = get_supabase()
    res = (
        sb.table("workspaces")
        .select("*")
        .eq("id", workspace_id)
        .limit(1)
        .execute()
    )
    return res.data[0] if res.data else None


def upsert_workspace(workspace: dict) -> dict | None:
    if not settings.supabase_url:
        return None
    sb = get_supabase()
    res = sb.table("workspaces").upsert(workspace).execute()
    return res.data[0] if res.data else None
