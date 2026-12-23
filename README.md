# rls-why

<!-- mcp-name: io.github.ahmadyoosuf/rls-why -->

Postgres row-level security answers with silence. A query returns three rows and you cannot tell whether the other nine do not exist or are being filtered.

`rls-why` shows which policies decided each row, as a specific user, and then checks its own answer against what Postgres actually returned. A hidden row lists every permissive policy that said no, since they OR together. A visible row names the policy that let it through. A restrictive policy that blocks a row is named on its own.

```
$ rls-why explain --dsn "$DATABASE_URL" --table public.orders \
    --claims '{"role":"authenticated","org":"1111...","email":"ahmad@acme.test"}'

public.orders  role=authenticated
4 rows checked, 3 visible, 1 hidden

(0,1)  allow  id=1                     own_row, tenant_read
(0,2)  allow  id=2                     tenant_read
(0,3)  deny   id=3                     own_row, tenant_read
              own_row (permissive): (email = (auth.jwt() ->> 'email'::text))
              tenant_read (permissive): (tenant_id = ((auth.jwt() ->> 'org'::text))::uuid)
(0,4)  allow  id=4                     own_row

blocked by: own_row (1 rows), tenant_read (1 rows)

check: explanation matches Postgres
```

Row 4 is the one worth noticing. It belongs to another tenant and is still visible, and `own_row` is the only policy that let it through.

If you are writing or reviewing policies by hand, the checklist I use is in [docs/rls-policy-review.md](docs/rls-policy-review.md).

## Install

```
pip install rls-why
```

Python 3.9+ and a reachable Postgres. The MCP server needs Python 3.10 or newer, because the MCP library does. A built wheel and sdist are attached to each [release](https://github.com/ahmadyoosuf/rls-why/releases).

## Try it

```
python demo/run.py
```

It starts a throwaway Postgres, loads a two-tenant schema with the kind of overlapping policies that cause this, and runs all three commands against it. Nothing to configure. Needs `pip install pgserver`.

## Use it from Claude Code, Codex or Cursor

`rls-why mcp` runs as an MCP server over stdio, so the agent checks the policy itself instead of reasoning about it from memory. Two tools: `explain_rows` and `check_insert_row`. The server ships with the package, so there is nothing extra to install.

Claude Code:

```
claude mcp add --env RLS_WHY_DSN="$DATABASE_URL" --transport stdio rls-why -- rls-why mcp
```

Codex, in `~/.codex/config.toml`:

```
[mcp_servers.rls-why]
command = "rls-why"
args = ["mcp"]
env = { RLS_WHY_DSN = "postgresql://..." }
```

Cursor, in `.cursor/mcp.json`:

```
{
  "mcpServers": {
    "rls-why": {
      "command": "rls-why",
      "args": ["mcp"],
      "env": { "RLS_WHY_DSN": "postgresql://..." }
    }
  }
}
```

The connection string needs a role that may act as the user you are simulating, the `postgres` user in Supabase or a role granted membership of `authenticated`, and that role also has to read the rows hidden from the user. Then "why can't this user see order 3" is answered by `explain_rows` against the real policies, with the tool checking its own answer against Postgres.

## Commands

`rls-why explain` reads the table as a given role and claim set, evaluates every policy that applies, and combines them the way Postgres does: permissive policies OR together, restrictive policies AND.

- `--dsn` connection string
- `--table schema.table`
- `--role` database role, default `authenticated`
- `--claims` JSON for `request.jwt.claims`, `--jwt` to take the claims from a token, or `--sub` for the user id alone
- `--limit` rows to check, default 50
- `--json` for scripts and agents

`rls-why check-insert` takes the row you are trying to write and reports which `WITH CHECK` policy rejects it, without writing anything.

```
$ rls-why check-insert --dsn "$DATABASE_URL" --table public.orders \
    --values '{"id":10,"tenant_id":"2222...","total":5}' --claims '{"role":"authenticated","org":"1111..."}'

public.orders  role=authenticated  insert rejected

fail  write_own_tenant: (tenant_id = ((auth.jwt() ->> 'org'::text))::uuid)

check: explanation matches Postgres
```

`rls-why check-update` answers the other half of the same question. Postgres needs a SELECT policy to see a row before it can update it, then the UPDATE policy's `USING` to reach it, then `WITH CHECK` to accept the new values. It reports all three, and whether the row is visible at all.

```
$ rls-why check-update --dsn "$DATABASE_URL" --table public.orders \
    --where 'id = 1' --values '{"tenant_id":"2222..."}' --claims '{"role":"authenticated","org":"1111..."}'

public.orders  role=authenticated  update rejected
row: id = 1
visible to this user: yes

pass  update_own_tenant (using): (tenant_id = ((auth.jwt() ->> 'org'::text))::uuid)
fail  update_own_tenant (with_check): ((tenant_id = ...) AND (total >= 0))

postgres updated 0 row(s)

check: explanation matches Postgres
```

`rls-why policies` lists the policies on a table in the order Postgres applies them.

## How it decides

It sets the role and the JWT claims on the session the same way PostgREST does, evaluates each policy's `USING` expression against each row as that user, then runs the plain query as that user and compares the two answers. When they disagree, it says so instead of guessing: a policy that calls a function, reads another table, or depends on `ctid` cannot always be explained row by row.

## Glama

Listed on Glama: https://glama.ai/mcp/servers/ahmadyoosuf/rls-why

Browse the two tools there, or try the server online in MCP Inspector: https://glama.ai/mcp/inspector

## Limits

- `SELECT` visibility, `INSERT` checks and `UPDATE` reachability. `DELETE` is not covered yet.
- A policy that subqueries another table is evaluated with the row's values in place; if that changes the answer, the check line reports the disagreement.
- Connect as a role that may act as the user you are simulating: the `postgres` user in Supabase, or any role granted membership of `authenticated`. That role also has to read the rows hidden from the user, which is what table ownership or BYPASSRLS gives it.
- A permission error is reported as itself, not as a policy failure. `permission denied for table orders` means the grant is missing, not that a policy said no.

MIT.
