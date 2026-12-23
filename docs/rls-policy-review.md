# How I check an RLS policy before it ships

Most row level security bugs I run into are not missing policies. They are policies that exist, pass the "is RLS on" check, and still let the wrong person through. So the review is less about whether a policy is there and more about what it does to a row that belongs to someone else.

Here is the table I use to think it through. An organization owns projects, and members of the organization can see them.

```sql
create table public.projects (
  id uuid primary key default gen_random_uuid(),
  org_id uuid not null references public.orgs(id),
  name text not null,
  plan text not null default 'free',
  created_by uuid not null
);
alter table public.projects enable row level security;
```

Six things I check.

## 1. Is the condition about the row, or just about the session?

```sql
create policy "signed in can read" on public.projects
  for select to authenticated using (auth.uid() is not null);
```

This is the one I see most often, and it looks reasonable. It checks that someone is signed in. It does not check that the someone belongs to the organization that owns the row, so every signed-in user reads every organization's projects. The condition has to reach the row itself:

```sql
create policy "members can read" on public.projects
  for select to authenticated
  using (exists (
    select 1 from public.org_members m
    where m.org_id = projects.org_id and m.user_id = auth.uid()
  ));
```

## 2. Does the policy say who it is for?

A policy with no TO clause applies to PUBLIC, which includes anon, so an anon request is subject to that policy rather than excluded from it. If the browser holds the publishable key, that is the wrong default. Name the role:

```sql
create policy "members can read" on public.projects
  for select to authenticated using (/* the condition above */);
```

## 3. Is one loose policy undoing a strict one?

Permissive policies for the same command combine with OR, so a correct policy added next to a loose one changes nothing. The loose one already passes for every row.

```sql
create policy "public read" on public.projects for select using (true);
create policy "members" on public.projects for select to authenticated
  using (exists (select 1 from public.org_members m
                 where m.org_id = projects.org_id and m.user_id = auth.uid()));
```

If two conditions both have to hold, one of them has to be restrictive:

```sql
create policy "members only" on public.projects
  as restrictive for select to authenticated
  using (exists (select 1 from public.org_members m
                 where m.org_id = projects.org_id and m.user_id = auth.uid()));
```

## 4. Does UPDATE check the row it writes?

USING decides which rows you can reach. WITH CHECK decides what the row may look like afterwards. With only USING, a member can move a project out of their organization by changing org_id, because nothing checks the new value.

```sql
create policy "members can update" on public.projects
  for update to authenticated
  using (is_org_member(org_id))
  with check (is_org_member(org_id));
```

INSERT is the same shape with no USING at all. It only has WITH CHECK, and if you leave it out the new row is not checked.

## 5. Is the row the right unit?

RLS filters rows, not columns. If the row carries plan, credits or role, then an update policy that allows the row allows those columns too. Either move the column out of the table the client can write, or narrow the grant:

```sql
revoke update on public.projects from authenticated;
grant update (name) on public.projects to authenticated;
```

## 6. Have you watched it fail?

Run it as the user, as a second user, and as anon, and read the counts rather than the absence of an error.

```sql
set local role authenticated;
select set_config('request.jwt.claims', '{"sub":"<user-uuid>","role":"authenticated"}', true);
select count(*) from public.projects;
```

Two things I have got wrong at this step myself: a count of zero is not proof that RLS is working, and a count above zero is not proof that it is broken. From the outside a WHERE clause and a policy look the same, and both give you the same number.

## The checker

rls-why is what I use for the last step. It evaluates each policy against each row as that user, then runs the real query as that user and compares its own explanation with what Postgres returned. When a row is hidden it names the policy that hid it, and when its explanation and Postgres disagree it says so instead of giving you a confident answer. It is MIT licensed, and the source is at https://github.com/ahmadyoosuf/rls-why.

If you have a policy you are not sure about, open a thread in the discussions with the policy and its table definition and I will work through it there.
