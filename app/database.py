from concurrent.futures import ThreadPoolExecutor
from supabase import Client, create_client
from app.config import get_settings

_supabase: Client | None = None
_db_executor = ThreadPoolExecutor(max_workers=2, thread_name_prefix="dhm-db")


def get_supabase() -> Client | None:
    global _supabase
    settings = get_settings()
    if not settings.supabase_url:
        return None
    if _supabase is None:
        key = settings.supabase_service_key or settings.supabase_key
        if not key:
            return None
        try:
            _supabase = create_client(settings.supabase_url, key)
        except Exception:
            return None
    return _supabase


def _insert_request_sync(entry: dict) -> None:
    try:
        sb = get_supabase()
        if sb is not None:
            sb.table("request_logs").insert(entry).execute()
    except Exception:
        # Never crash or block live AI traffic when optional Supabase is unreachable
        pass


def log_request(entry: dict) -> None:
    """Non-blocking background request logging to Supabase (never stalls the event loop)."""
    settings = get_settings()
    if not settings.supabase_url:
        return
    _db_executor.submit(_insert_request_sync, dict(entry))


def get_workspace(workspace_id: str) -> dict | None:
    settings = get_settings()
    if not settings.supabase_url:
        return None
    try:
        sb = get_supabase()
        if sb is None:
            return None
        res = (
            sb.table("workspaces")
            .select("*")
            .eq("id", workspace_id)
            .limit(1)
            .execute()
        )
        return res.data[0] if res.data else None
    except Exception:
        return None


def upsert_workspace(workspace: dict) -> dict | None:
    settings = get_settings()
    if not settings.supabase_url:
        return None
    try:
        sb = get_supabase()
        if sb is None:
            return None
        res = sb.table("workspaces").upsert(workspace).execute()
        return res.data[0] if res.data else None
    except Exception:
        return None
