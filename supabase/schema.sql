-- DHM Intelligence — AI Control Plane (Supabase / PostgreSQL Schema)
-- Run this once in your Supabase SQL Editor to enable persistent spend & audit logs.

create table if not exists public.workspaces (
    id text primary key,
    name text not null,
    daily_budget numeric(12, 4) not null default 10.00,
    monthly_budget numeric(12, 4) not null default 100.00,
    daily_token_limit bigint not null default 0,
    monthly_token_limit bigint not null default 0,
    active boolean not null default true,
    created_at timestamptz not null default now(),
    updated_at timestamptz not null default now()
);

create table if not exists public.request_logs (
    id bigserial primary key,
    trace_id text,
    workspace_id text not null default 'default',
    model text not null,
    cached boolean not null default false,
    prompt_tokens integer not null default 0,
    completion_tokens integer not null default 0,
    cost_usd numeric(14, 8) not null default 0,
    created_at timestamptz not null default now()
);

-- Safe migrations for existing deployments
alter table public.workspaces add column if not exists daily_token_limit bigint not null default 0;
alter table public.workspaces add column if not exists monthly_token_limit bigint not null default 0;
alter table public.request_logs add column if not exists trace_id text;

create index if not exists idx_request_logs_ws_created
    on public.request_logs (workspace_id, created_at desc);

create index if not exists idx_request_logs_trace_id
    on public.request_logs (trace_id)
    where trace_id is not null;

-- Enforce Row-Level Security (RLS) so anon keys can NEVER read or write tenant data
alter table public.workspaces enable row level security;
alter table public.request_logs enable row level security;

-- Deny all direct access to anon/authenticated by default; server uses service_role key
drop policy if exists "deny_anon_workspaces" on public.workspaces;
create policy "deny_anon_workspaces"
    on public.workspaces
    for all
    to anon, authenticated
    using (false)
    with check (false);

drop policy if exists "deny_anon_request_logs" on public.request_logs;
create policy "deny_anon_request_logs"
    on public.request_logs
    for all
    to anon, authenticated
    using (false)
    with check (false);

create or replace view public.daily_workspace_spend as
select
    workspace_id,
    date_trunc('day', created_at) as spend_day,
    count(*) as total_requests,
    count(*) filter (where cached) as cache_hits,
    coalesce(sum(cost_usd), 0) as total_cost_usd
from public.request_logs
group by workspace_id, date_trunc('day', created_at);
