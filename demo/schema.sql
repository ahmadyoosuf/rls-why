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

-- demo policies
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
