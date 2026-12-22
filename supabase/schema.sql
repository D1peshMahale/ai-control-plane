-- DHM Intelligence — AI Control Plane (Supabase / PostgreSQL Schema)
-- Run this once in your Supabase SQL Editor to enable persistent spend & audit logs.

create table if not exists public.workspaces (
    id text primary key,
    name text not null,
    daily_budget numeric(12, 4) not null default 10.00,
    monthly_budget numeric(12, 4) not null default 100.00,
    active boolean not null default true,
    created_at timestamptz not null default now(),
    updated_at timestamptz not null default now()
);

create table if not exists public.request_logs (
    id bigserial primary key,
    workspace_id text not null default 'default',
    model text not null,
    cached boolean not null default false,
    prompt_tokens integer not null default 0,
    completion_tokens integer not null default 0,
    cost_usd numeric(14, 8) not null default 0,
    created_at timestamptz not null default now()
);

create index if not exists idx_request_logs_ws_created
    on public.request_logs (workspace_id, created_at desc);

create or replace view public.daily_workspace_spend as
select
    workspace_id,
    date_trunc('day', created_at) as spend_day,
    count(*) as total_requests,
    count(*) filter (where cached) as cache_hits,
    coalesce(sum(cost_usd), 0) as total_cost_usd
from public.request_logs
group by workspace_id, date_trunc('day', created_at);
