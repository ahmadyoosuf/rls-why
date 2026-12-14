from __future__ import annotations

import os

from .engine import RlsError, check_insert, explain, load_claims
from .render import insert_text, text

INSTRUCTIONS = (
    "Debug Postgres row-level security. explain_rows reports which policy allows or hides each row "
    "for a given role and JWT claim set, and checks the answer against what Postgres returned. "
    "check_insert_row says which WITH CHECK policy rejects a write, without writing anything. "
    "The connection string comes from the dsn argument or RLS_WHY_DSN."
)


def build(default_dsn: str | None = None):
    from mcp.server.mcpserver import MCPServer

    server = MCPServer(name="rls-why", instructions=INSTRUCTIONS)

    def resolve(dsn: str | None) -> str:
        value = dsn or default_dsn or os.environ.get("RLS_WHY_DSN")
        if not value:
            raise RlsError("no connection string: pass dsn or set RLS_WHY_DSN")
        return value

    @server.tool()
    def explain_rows(table: str, claims: str = "{}", role: str = "authenticated", dsn: str = "", limit: int = 50) -> str:
        """Show which policy decides each row for a user. claims is JSON for request.jwt.claims."""
        try:
            result = explain(
                dsn=resolve(dsn or None),
                table=table,
                role=role,
                claims=load_claims(None, claims, None),
                limit=limit,
            )
            return text(result)
        except RlsError as exc:
            return f"rls-why: {exc}"

    @server.tool()
    def check_insert_row(table: str, values: str, claims: str = "{}", role: str = "authenticated", dsn: str = "") -> str:
        """Would this insert pass every WITH CHECK policy. values is the row as JSON."""
        import json

        try:
            parsed = json.loads(values)
        except json.JSONDecodeError as exc:
            return f"rls-why: values is not valid JSON: {exc}"
        try:
            result = check_insert(
                dsn=resolve(dsn or None),
                table=table,
                values=parsed,
                role=role,
                claims=load_claims(None, claims, None),
            )
            return insert_text(result)
        except RlsError as exc:
            return f"rls-why: {exc}"

    return server


def run(dsn: str | None = None) -> None:
    build(dsn).run("stdio")
