-- A Supabase-shaped Storage failure: an unrelated bucket's policy decides the request.
create schema if not exists storage;

create table auth.users (id uuid primary key, email text);
insert into auth.users (id, email) values ('aaaaaaaa-0000-0000-0000-000000000001', 'ahmad@acme.test');

create table storage.objects (
  id bigint primary key,
  bucket_id text not null,
  name text,
  owner uuid
);
alter table storage.objects enable row level security;
grant usage on schema storage to authenticated;
grant select, insert on storage.objects to authenticated;

create table public.subscriptions (id bigint primary key, user_id uuid not null, plan text);
alter table public.subscriptions enable row level security;
grant select on public.subscriptions to authenticated;

-- The nested policy still reads auth.users, which authenticated cannot select.
create policy read_own_subscription on public.subscriptions for select to authenticated
  using (user_id = (select id from auth.users u where u.id = auth.uid()));

create policy blog_insert on storage.objects for insert to authenticated
  with check (bucket_id = 'blog' and owner = auth.uid());

create policy logo_insert on storage.objects for insert to authenticated
  with check (
    bucket_id = 'logos'
    and exists (select 1 from public.subscriptions s where s.user_id = auth.uid() and s.plan = 'pro')
  );
