---
name: Bug report
about: A row is explained wrongly, or the check disagrees with Postgres
labels: bug
---

**What happened**

<!-- The command you ran, and what it printed. -->

**What you expected instead**

**Setup**

- Postgres version:
- Supabase, RDS or local:
- `rls-why --version`:
- Role and claims used (`--role`, `--claims`), secrets removed:

**The policies**

```sql
-- output of: select * from pg_policies where tablename = 'your_table';
```

**Did the check line agree?**

<!-- "check: explanation matches Postgres", or what the disagreement said. -->
