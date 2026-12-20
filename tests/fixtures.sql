create role anon nologin;
create role authenticated nologin;
create schema if not exists auth;

create or replace function auth.jwt() returns jsonb language sql stable as $$
  select coalesce(nullif(current_setting('request.jwt.claims', true), ''), '{}')::jsonb
$$;

create or replace function auth.uid() returns uuid language sql stable as $$
  select nullif(auth.jwt() ->> 'sub', '')::uuid
$$;

create table public.orders (
  id bigint primary key,
  tenant_id uuid not null,
  email text,
  total numeric not null,
  note text
);

alter table public.orders enable row level security;
grant usage on schema public to authenticated;
grant usage on schema auth to authenticated;
grant execute on all functions in schema auth to authenticated;
grant select, insert, update on public.orders to authenticated;

create policy tenant_read on public.orders for select to authenticated
  using (tenant_id = (auth.jwt() ->> 'org')::uuid);

create policy own_row on public.orders for select to authenticated
  using (email = auth.jwt() ->> 'email');

create policy write_own_tenant on public.orders for insert to authenticated
  with check (tenant_id = (auth.jwt() ->> 'org')::uuid);

insert into public.orders (id, tenant_id, email, total, note) values
  (1, '11111111-1111-1111-1111-111111111111', 'ahmad@acme.test', 120.00, 'acme order'),
  (2, '11111111-1111-1111-1111-111111111111', 'sam@acme.test', 80.00, 'acme order'),
  (3, '22222222-2222-2222-2222-222222222222', 'lee@globex.test', 500.00, 'globex order'),
  (4, '22222222-2222-2222-2222-222222222222', 'ahmad@acme.test', 42.00, 'cross-tenant by email');

create table public.notes (
  id bigint primary key,
  body text
);
alter table public.notes enable row level security;
grant select on public.notes to authenticated;
insert into public.notes (id, body) values (1, 'no policy on this table');

create policy update_own_tenant on public.orders for update to authenticated
  using (tenant_id = (auth.jwt() ->> 'org')::uuid)
  with check (tenant_id = (auth.jwt() ->> 'org')::uuid and total >= 0);

create table public.documents (
  id bigint primary key,
  org_id uuid not null,
  path text not null
);

alter table public.documents enable row level security;
grant select on public.documents to authenticated;

-- a LIKE pattern, which is common and used to break evaluation
create policy public_paths on public.documents for select to authenticated
  using (path like '/public/%');

-- a policy that names the table inside a subquery, the usual multi-tenant shape
create policy member_docs on public.documents for select to authenticated
  using (exists (
    select 1 from public.orders o
    where o.tenant_id = documents.org_id and o.email = auth.jwt() ->> 'email'
  ));

insert into public.documents (id, org_id, path) values
  (1, '11111111-1111-1111-1111-111111111111', '/public/readme'),
  (2, '11111111-1111-1111-1111-111111111111', '/private/notes'),
  (3, '22222222-2222-2222-2222-222222222222', '/public/other'),
  (4, '22222222-2222-2222-2222-222222222222', '/private/globex'),
  (5, '33333333-3333-3333-3333-333333333333', '/private/nowhere');

create table public.notes_only_restrictive (
  id bigint primary key,
  kind text not null
);

alter table public.notes_only_restrictive enable row level security;
grant select on public.notes_only_restrictive to authenticated;

create policy only_restrictive on public.notes_only_restrictive as restrictive for select to authenticated
  using (kind = 'keep');

insert into public.notes_only_restrictive (id, kind) values
  (1, 'keep'),
  (2, 'drop');

create table public.legacy_claims (
  id bigint primary key,
  email text not null
);

alter table public.legacy_claims enable row level security;
grant select on public.legacy_claims to authenticated;

-- reads the per-claim setting, as older Supabase helper functions do
create policy legacy_claim on public.legacy_claims for select to authenticated
  using (email = current_setting('request.jwt.claim.email', true));

insert into public.legacy_claims (id, email) values
  (1, 'ahmad@acme.test'),
  (2, 'someone@else.test');
