-- CT Luxone — Supabase schema
-- Run this in the Supabase dashboard: SQL Editor -> New query -> Run.
-- The app connects with the service_role key, which bypasses Row Level
-- Security. RLS is enabled with no public policies so the anon/public API
-- key cannot read or write these tables directly.

create extension if not exists "pgcrypto";

-- ---------------------------------------------------------------------------
-- users
-- ---------------------------------------------------------------------------
create table if not exists public.users (
  id uuid primary key default gen_random_uuid(),
  username text not null unique,
  full_name text not null,
  email text not null,
  role text not null default 'teller',
  password_hash text not null,
  last_login timestamptz,
  must_change_credentials boolean not null default false,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create unique index if not exists users_username_lower_idx on public.users (lower(username));

-- ---------------------------------------------------------------------------
-- products
-- ---------------------------------------------------------------------------
create table if not exists public.products (
  id uuid primary key default gen_random_uuid(),
  name text not null,
  category text not null default 'bespoke',
  description text not null default '',
  image text not null default '',
  status text not null default 'active' check (status in ('active', 'draft', 'archived')),
  featured boolean not null default false,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create index if not exists products_status_idx on public.products (status);
create index if not exists products_featured_idx on public.products (featured);

-- ---------------------------------------------------------------------------
-- Row Level Security: lock the tables down. The server uses the service_role
-- key (which bypasses RLS); no policies are defined for anon/authenticated,
-- so those keys get no access.
-- ---------------------------------------------------------------------------
alter table public.users enable row level security;
alter table public.products enable row level security;

-- The server authenticates with the service_role key, which bypasses RLS but
-- still needs table privileges. Grant it full access; leave anon/authenticated
-- without grants so the public API keys cannot touch these tables.
grant all privileges on table public.users to service_role;
grant all privileges on table public.products to service_role;
