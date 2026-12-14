-- AI Security Scanner Agent. Run once in Supabase: SQL Editor > New query > paste > Run.
-- Tables start with ss_ so they can share a project with other apps.

create table if not exists ss_targets (
  id uuid primary key default gen_random_uuid(),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  host text not null,
  url text not null,
  visitor text,
  declared_by text,
  token text not null,
  status text not null default 'pending',
  verified_at timestamptz,
  verified_via text,
  attempts jsonb not null default '[]'::jsonb
);
create index if not exists ss_targets_visitor_idx on ss_targets (visitor, created_at desc);

create table if not exists ss_scans (
  id uuid primary key default gen_random_uuid(),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  target_id uuid references ss_targets (id) on delete set null,
  host text not null,
  url text not null,
  visitor text,
  status text not null default 'running',
  step text not null default 'authorize',
  authorization jsonb,
  plan jsonb,
  recon jsonb,
  recon_brief jsonb,
  checks jsonb,
  scan_job jsonb,
  raw jsonb,
  candidates jsonb,
  findings jsonb,
  technologies jsonb,
  report jsonb,
  summary text,
  counts jsonb,
  reviews jsonb not null default '{}'::jsonb,
  events jsonb not null default '[]'::jsonb,
  models jsonb not null default '{}'::jsonb,
  featured boolean not null default false,
  error text,
  failures integer not null default 0,
  lease_until timestamptz
);
create index if not exists ss_scans_visitor_idx on ss_scans (visitor, created_at desc);
create index if not exists ss_scans_featured_idx on ss_scans (featured) where featured;

-- The app talks to these tables only from the server with the secret key.
alter table ss_targets enable row level security;
alter table ss_scans enable row level security;
grant all on ss_targets, ss_scans to service_role;
