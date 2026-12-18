# Contributing

A bug report with a policy snippet is worth more than a patch. Most of the ones I have seen turn into a fix the same day.

## Reporting a bug

Include:

- Postgres version (`select version()`), and whether it is Supabase, RDS or a local server.
- The output of `select * from pg_policies where tablename = 'your_table'`.
- The role and claims you used (`--role`, `--claims`), with real values replaced.
- What you expected, and what `rls-why` said instead.
- Whether the `check:` line agreed with Postgres or not. If it disagreed, that is the bug I care about most.

## Running it

```
git clone https://github.com/ahmadyoosuf/rls-why
cd rls-why
python -m venv .venv && . .venv/bin/activate
pip install -e . pgserver pytest
pytest -q
```

The tests start their own Postgres through `pgserver`, so there is nothing to configure.

## Pull requests

- One change per PR. A behaviour change needs a test in `tests/`.
- Keep the output stable. People pipe `--json` into other tools, so new fields are fine and renamed ones are not.
- Commit messages: a short imperative line, then why it changed if that is not obvious.
- A new policy case belongs in `tests/fixtures.sql` as a row that fails before your change and passes after it.

## Scope

In scope: SELECT visibility, INSERT checks, UPDATE reachability, and the MCP tools over those. Not yet: DELETE, and per-policy performance.
