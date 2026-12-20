from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any

import psycopg
from psycopg import sql


class RlsError(RuntimeError):
    pass


@dataclass
class Policy:
    name: str
    permissive: bool
    roles: list[str]
    cmd: str
    qual: str | None
    with_check: str | None

    def applies_to(self, command: str, role: str) -> bool:
        if self.cmd not in ("ALL", command):
            return False
        return "public" in self.roles or role in self.roles

    def expression(self, command: str) -> str | None:
        if command == "INSERT":
            return self.with_check
        return self.qual


@dataclass
class RowResult:
    ctid: str
    values: dict[str, Any]
    visible: bool
    checks: list[dict[str, Any]]

    def failed_policies(self) -> list[dict[str, Any]]:
        return [c for c in self.checks if not c["passed"]]

    def passed_policies(self) -> list[dict[str, Any]]:
        return [c for c in self.checks if c["passed"]]


@dataclass
class Explanation:
    schema: str
    table: str
    role: str
    command: str
    claims: dict[str, Any]
    rls_enabled: bool
    forced: bool
    owner: str
    policies: list[Policy]
    rows: list[RowResult]
    engine_visible: list[str]
    agrees: bool
    notes: list[str]

    @property
    def hidden(self) -> list[RowResult]:
        return [r for r in self.rows if not r.visible]


def _split_table(name: str) -> tuple[str, str]:
    if "." in name:
        schema, table = name.split(".", 1)
        return schema, table
    return "public", name


def _claims_from_jwt(token: str) -> dict[str, Any]:
    import base64

    parts = token.split(".")
    if len(parts) < 2:
        raise RlsError("--jwt is not a JWT (expected header.payload.signature)")
    payload = parts[1] + "=" * (-len(parts[1]) % 4)
    return json.loads(base64.urlsafe_b64decode(payload))


def load_claims(sub: str | None, claims: str | None, jwt: str | None) -> dict[str, Any]:
    out: dict[str, Any] = {}
    if jwt:
        out.update(_claims_from_jwt(jwt))
    if claims:
        try:
            out.update(json.loads(claims))
        except json.JSONDecodeError as exc:
            raise RlsError(f"--claims is not valid JSON: {exc}") from exc
    if sub:
        out["sub"] = sub
    if "role" not in out:
        out["role"] = "authenticated"
    return out


def connect(dsn: str) -> psycopg.Connection:
    return psycopg.connect(dsn, autocommit=True)


def enter_session(conn: psycopg.Connection, role: str, claims: dict[str, Any]) -> None:
    """Put the session in the simulated user's shoes the way PostgREST does."""
    with conn.cursor() as cur:
        cur.execute(sql.SQL("SET ROLE {}").format(sql.Identifier(role)))
        cur.execute("SELECT set_config('request.jwt.claims', %s, false)", (json.dumps(claims),))
        # Older Supabase helper functions read the per-claim settings rather than the JSON blob,
        # so set both, the way PostgREST did before it settled on request.jwt.claims.
        for key, value in claims.items():
            if isinstance(value, (str, int, float)):
                cur.execute(
                    "SELECT set_config(%s, %s, false)", (f"request.jwt.claim.{key}", str(value))
                )
        cur.execute("SELECT set_config('request.jwt.claim.role', %s, false)", (str(claims.get("role", role)),))


def act_as(user: psycopg.Connection, role: str, claims: dict[str, Any]) -> None:
    """Put the session in the user's shoes, and say how to fix it when that is refused."""
    try:
        enter_session(user, role, claims)
    except psycopg.Error as exc:
        raise RlsError(
            f"cannot act as role {role!r}: {str(exc).strip().splitlines()[0]}. "
            f"Connect as a role that may act as {role!r}, such as the postgres user in Supabase, "
            f"or run: grant {role} to <the role you connect as>;"
        ) from exc


def table_facts(conn: psycopg.Connection, schema: str, table: str) -> dict[str, Any]:
    with conn.cursor() as cur:
        cur.execute(
            """
            SELECT c.relrowsecurity, c.relforcerowsecurity, pg_get_userbyid(c.relowner)
            FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
            WHERE n.nspname = %s AND c.relname = %s
            """,
            (schema, table),
        )
        row = cur.fetchone()
    if row is None:
        raise RlsError(f"table {schema}.{table} not found")
    return {"rls_enabled": row[0], "forced": row[1], "owner": row[2]}


def load_policies(conn: psycopg.Connection, schema: str, table: str) -> list[Policy]:
    with conn.cursor() as cur:
        cur.execute(
            """
            SELECT policyname, permissive, roles::text[], cmd, qual, with_check
            FROM pg_policies WHERE schemaname = %s AND tablename = %s
            ORDER BY policyname
            """,
            (schema, table),
        )
        rows = cur.fetchall()
    return [
        Policy(name=r[0], permissive=(r[1] == "PERMISSIVE"), roles=list(r[2]), cmd=r[3], qual=r[4], with_check=r[5])
        for r in rows
    ]


def candidate_rows(conn: psycopg.Connection, schema: str, table: str, limit: int) -> list[tuple[str, dict[str, Any]]]:
    """Every row in the table, read as the owner with RLS bypassed."""
    with conn.cursor() as cur:
        cur.execute("SET row_security = off")
        cur.execute(
            sql.SQL("SELECT ctid::text, to_jsonb(t) FROM {}.{} t LIMIT %s").format(
                sql.Identifier(schema), sql.Identifier(table)
            ),
            (limit,),
        )
        return [(r[0], r[1]) for r in cur.fetchall()]


def row_expression_query(schema: str, table: str, expression: str) -> sql.Composed:
    """One policy expression against one row, with the row supplied as a record.

    The derived table carries the table's own name so a policy that refers to the
    table by name, as multi-tenant policies do, still resolves. Percent signs in
    the expression are doubled because psycopg reads the whole query text for
    placeholders whenever parameters are passed, and LIKE patterns contain them.
    """
    return sql.SQL(
        "SELECT COALESCE(({})::boolean, false) FROM (SELECT * FROM jsonb_populate_record(NULL::{}.{}, %s::jsonb)) {}"
    ).format(
        sql.SQL(expression.replace("%", "%%")),
        sql.Identifier(schema),
        sql.Identifier(table),
        sql.Identifier(table),
    )


def evaluate(
    conn: psycopg.Connection, schema: str, table: str, row: dict[str, Any], expression: str
) -> tuple[bool, str | None]:
    """Evaluate one policy expression against one row, as the simulated user.

    The row is handed to the expression as a record, not read back from the table,
    so RLS cannot hide the row from the check itself.
    """
    query = row_expression_query(schema, table, expression)
    with conn.cursor() as cur:
        try:
            cur.execute(query, (json.dumps(row),))
            result = cur.fetchone()
        except psycopg.Error as exc:
            conn.rollback()
            return False, str(exc).strip().splitlines()[0]
    if result is None:
        return False, "expression returned no row"
    return bool(result[0]), None


def visible_ctids(conn: psycopg.Connection, schema: str, table: str, limit: int) -> list[str]:
    with conn.cursor() as cur:
        cur.execute("SET row_security = on")
        cur.execute(
            sql.SQL("SELECT ctid::text FROM {}.{} LIMIT %s").format(sql.Identifier(schema), sql.Identifier(table)),
            (limit,),
        )
        return [r[0] for r in cur.fetchall()]


def explain(
    dsn: str,
    table: str,
    role: str = "authenticated",
    claims: dict[str, Any] | None = None,
    command: str = "SELECT",
    limit: int = 50,
) -> Explanation:
    schema, name = _split_table(table)
    claims = claims or {"role": role}
    notes: list[str] = []

    admin = connect(dsn)
    facts = table_facts(admin, schema, name)
    policies = load_policies(admin, schema, name)
    candidates = candidate_rows(admin, schema, name, limit)

    user = connect(dsn)
    try:
        act_as(user, role, claims)
    except RlsError:
        admin.close()
        raise

    try:
        engine_rows = visible_ctids(user, schema, name, limit)
    except psycopg.Error as exc:
        admin.close()
        user.close()
        raise RlsError(f"query failed as {role!r}: {str(exc).strip().splitlines()[0]}") from exc

    applicable = [p for p in policies if p.applies_to(command, role)]
    permissive = [p for p in applicable if p.permissive]
    restrictive = [p for p in applicable if not p.permissive]

    if facts["owner"] == role and not facts["forced"]:
        notes.append(f"{role} owns the table and RLS is not forced, so policies are bypassed.")
    if not applicable:
        notes.append(f"No {command} policy applies to {role}. RLS denies by default.")
    elif not permissive:
        notes.append(
            f"No permissive {command} policy applies to {role}. Only a permissive policy can allow a row, "
            "so RLS hides every row even where the restrictive policies pass."
        )

    rows: list[RowResult] = []
    for ctid, values in candidates:
        checks: list[dict[str, Any]] = []
        for policy in permissive + restrictive:
            expr = policy.expression(command)
            passed, error = (True, None) if expr is None else evaluate(user, schema, name, values, expr)
            checks.append(
                {
                    "policy": policy.name,
                    "permissive": policy.permissive,
                    "expression": expr,
                    "passed": passed,
                    "error": error,
                }
            )
        permissive_pass = any(c["passed"] for c in checks if c["permissive"])
        restrictive_pass = all(c["passed"] for c in checks if not c["permissive"])
        visible = (permissive_pass if permissive else False) and restrictive_pass
        if facts["owner"] == role and not facts["forced"]:
            visible = True
        rows.append(RowResult(ctid=ctid, values=values, visible=visible, checks=checks))

    predicted = sorted(r.ctid for r in rows if r.visible)
    agrees = predicted == sorted(engine_rows)
    if not agrees:
        notes.append(
            "The per-policy explanation disagrees with what Postgres returned. "
            "A policy may use a subquery, a function, or a view that changes with the row."
        )

    user.close()
    admin.close()
    return Explanation(
        schema=schema,
        table=name,
        role=role,
        command=command,
        claims=claims,
        rls_enabled=facts["rls_enabled"],
        forced=facts["forced"],
        owner=facts["owner"],
        policies=policies,
        rows=rows,
        engine_visible=engine_rows,
        agrees=agrees,
        notes=notes,
    )


@dataclass
class InsertCheck:
    schema: str
    table: str
    role: str
    values: dict[str, Any]
    checks: list[dict[str, Any]]
    allowed: bool
    engine_allowed: bool
    agrees: bool
    notes: list[str]

    @property
    def blockers(self) -> list[dict[str, Any]]:
        return [c for c in self.checks if not c["passed"]]


def check_insert(
    dsn: str,
    table: str,
    values: dict[str, Any],
    role: str = "authenticated",
    claims: dict[str, Any] | None = None,
) -> InsertCheck:
    """Would this INSERT pass every WITH CHECK policy for this user?"""
    schema, name = _split_table(table)
    claims = claims or {"role": role}
    notes: list[str] = []

    admin = connect(dsn)
    facts = table_facts(admin, schema, name)
    policies = load_policies(admin, schema, name)
    admin.close()

    applicable = [p for p in policies if p.applies_to("INSERT", role)]
    if not applicable:
        notes.append(f"No INSERT policy applies to {role}. RLS rejects the write.")

    user = connect(dsn)
    act_as(user, role, claims)

    checks: list[dict[str, Any]] = []
    for policy in applicable:
        expr = policy.expression("INSERT")
        if expr is None:
            checks.append({"policy": policy.name, "expression": None, "passed": True, "error": None})
            continue
        query = row_expression_query(schema, name, expr)
        with user.cursor() as cur:
            try:
                cur.execute(query, (json.dumps(values),))
                passed, error = bool(cur.fetchone()[0]), None
            except psycopg.Error as exc:
                user.rollback()
                passed, error = False, str(exc).strip().splitlines()[0]
        checks.append({"policy": policy.name, "expression": expr, "passed": passed, "error": error})

    allowed = bool(applicable) and all(c["passed"] for c in checks)
    if facts["owner"] == role and not facts["forced"]:
        allowed = True
        notes.append(f"{role} owns the table and RLS is not forced, so policies are bypassed.")

    # Ask Postgres the same question, inside a transaction we throw away.
    engine_allowed = False
    with user.cursor() as cur:
        try:
            cur.execute("BEGIN")
            columns = list(values)
            insert = sql.SQL("INSERT INTO {}.{} ({}) VALUES ({})").format(
                sql.Identifier(schema),
                sql.Identifier(name),
                sql.SQL(", ").join(sql.Identifier(c) for c in columns),
                sql.SQL(", ").join(sql.Placeholder() for _ in columns),
            )
            cur.execute(insert, [values[c] for c in columns])
            engine_allowed = True
        except psycopg.Error as exc:
            notes.append(f"Postgres said: {str(exc).strip().splitlines()[0]}")
        finally:
            user.rollback()
    user.close()

    agrees = allowed == engine_allowed
    if not agrees:
        notes.append("The per-policy explanation disagrees with what Postgres did with the insert.")

    return InsertCheck(
        schema=schema,
        table=name,
        role=role,
        values=values,
        checks=checks,
        allowed=allowed,
        engine_allowed=engine_allowed,
        agrees=agrees,
        notes=notes,
    )


@dataclass
class UpdateCheck:
    schema: str
    table: str
    role: str
    where: str
    values: dict[str, Any]
    row_found: bool
    select_visible: bool
    using_checks: list[dict[str, Any]]
    check_checks: list[dict[str, Any]]
    allowed: bool
    engine_rows: int | None
    agrees: bool
    notes: list[str]

    @property
    def blockers(self) -> list[dict[str, Any]]:
        return [c for c in self.using_checks + self.check_checks if not c["passed"]]


def _eval_against(conn: psycopg.Connection, schema: str, table: str, row: dict[str, Any], expression: str):
    return evaluate(conn, schema, table, row, expression)


def check_update(
    dsn: str,
    table: str,
    where: str,
    values: dict[str, Any],
    role: str = "authenticated",
    claims: dict[str, Any] | None = None,
) -> UpdateCheck:
    """Would this UPDATE reach the row and pass every USING and WITH CHECK policy?"""
    schema, name = _split_table(table)
    claims = claims or {"role": role}
    notes: list[str] = []

    admin = connect(dsn)
    facts = table_facts(admin, schema, name)
    policies = load_policies(admin, schema, name)
    with admin.cursor() as cur:
        cur.execute("SET row_security = off")
        cur.execute(
            sql.SQL("SELECT to_jsonb(t) FROM {}.{} t WHERE ").format(sql.Identifier(schema), sql.Identifier(name))
            + sql.SQL(where)
            + sql.SQL(" LIMIT 1")
        )
        fetched = cur.fetchone()
    admin.close()

    existing = fetched[0] if fetched else None
    row_found = existing is not None
    merged = {**(existing or {}), **values}

    user = connect(dsn)
    act_as(user, role, claims)

    select_visible = False
    if row_found:
        with user.cursor() as cur:
            try:
                cur.execute(
                    sql.SQL("SELECT 1 FROM {}.{} WHERE ").format(sql.Identifier(schema), sql.Identifier(name))
                    + sql.SQL(where)
                    + sql.SQL(" LIMIT 1")
                )
                select_visible = cur.fetchone() is not None
            except psycopg.Error as exc:
                user.rollback()
                notes.append(f"the SELECT side failed: {str(exc).strip().splitlines()[0]}")
    else:
        notes.append("no row matches that WHERE clause, so there is nothing to update")

    if row_found and not select_visible:
        notes.append(
            "the row is not visible to this user, and Postgres needs a SELECT policy to see a row before it can update it"
        )

    using_checks: list[dict[str, Any]] = []
    check_checks: list[dict[str, Any]] = []
    for policy in policies:
        if not policy.applies_to("UPDATE", role):
            continue
        if policy.qual is not None:
            passed, error = _eval_against(user, schema, name, existing or {}, policy.qual)
            using_checks.append(
                {"policy": policy.name, "kind": "using", "expression": policy.qual, "passed": passed, "error": error}
            )
        if policy.with_check is not None:
            passed, error = _eval_against(user, schema, name, merged, policy.with_check)
            check_checks.append(
                {
                    "policy": policy.name,
                    "kind": "with_check",
                    "expression": policy.with_check,
                    "passed": passed,
                    "error": error,
                }
            )

    update_policies = [p for p in policies if p.applies_to("UPDATE", role)]
    permissive = [p for p in update_policies if p.permissive]
    restrictive = [p for p in update_policies if not p.permissive]
    permissive_ok = any(
        c["passed"] for c in using_checks if any(p.name == c["policy"] and p.permissive for p in permissive)
    )
    restrictive_ok = all(
        c["passed"] for c in using_checks if any(p.name == c["policy"] and not p.permissive for p in restrictive)
    )
    checks_ok = all(c["passed"] for c in check_checks)
    allowed = row_found and select_visible and (permissive_ok if permissive else False) and restrictive_ok and checks_ok
    if not update_policies:
        notes.append(f"No UPDATE policy applies to {role}. RLS rejects the update.")
    if facts["owner"] == role and not facts["forced"]:
        allowed = row_found
        notes.append(f"{role} owns the table and RLS is not forced, so policies are bypassed.")

    engine_rows: int | None = None
    if row_found and values:
        with user.cursor() as cur:
            try:
                cur.execute("BEGIN")
                assignments = sql.SQL(", ").join(
                    sql.SQL("{} = {}").format(sql.Identifier(c), sql.Placeholder()) for c in values
                )
                cur.execute(
                    sql.SQL("UPDATE {}.{} SET ").format(sql.Identifier(schema), sql.Identifier(name))
                    + assignments
                    + sql.SQL(" WHERE ")
                    + sql.SQL(where),
                    list(values.values()),
                )
                engine_rows = cur.rowcount
            except psycopg.Error as exc:
                user.rollback()
                notes.append(f"Postgres said: {str(exc).strip().splitlines()[0]}")
                engine_rows = 0
            else:
                user.rollback()
    user.close()

    agrees = engine_rows is None or (engine_rows > 0) == allowed
    if not agrees:
        notes.append("The per-policy explanation disagrees with what Postgres did with the update.")

    return UpdateCheck(
        schema=schema,
        table=name,
        role=role,
        where=where,
        values=values,
        row_found=row_found,
        select_visible=select_visible,
        using_checks=using_checks,
        check_checks=check_checks,
        allowed=allowed,
        engine_rows=engine_rows,
        agrees=agrees,
        notes=notes,
    )
