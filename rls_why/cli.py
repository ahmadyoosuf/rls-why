from __future__ import annotations

import argparse
import sys

from . import __version__
from .engine import RlsError, check_insert, check_update, connect, explain, load_claims, load_policies, _split_table
from .render import as_json, insert_as_json, insert_text, text, update_as_json, update_text


def _explain(args: argparse.Namespace) -> int:
    claims = load_claims(args.sub, args.claims, args.jwt)
    result = explain(
        dsn=args.dsn,
        table=args.table,
        role=args.role,
        claims=claims,
        limit=args.limit,
    )
    print(as_json(result) if args.json else text(result))
    return 0


def _check_insert(args: argparse.Namespace) -> int:
    import json

    claims = load_claims(args.sub, args.claims, args.jwt)
    try:
        values = json.loads(args.values)
    except json.JSONDecodeError as exc:
        raise RlsError(f"--values is not valid JSON: {exc}") from exc
    if not isinstance(values, dict):
        raise RlsError("--values must be a JSON object")
    result = check_insert(dsn=args.dsn, table=args.table, values=values, role=args.role, claims=claims)
    print(insert_as_json(result) if args.json else insert_text(result))
    return 0 if result.allowed else 1


def _mcp(args: argparse.Namespace) -> int:
    from .mcp_server import run

    run(args.dsn)
    return 0


def _check_update(args: argparse.Namespace) -> int:
    import json

    claims = load_claims(args.sub, args.claims, args.jwt)
    try:
        values = json.loads(args.values)
    except json.JSONDecodeError as exc:
        raise RlsError(f"--values is not valid JSON: {exc}") from exc
    if not isinstance(values, dict) or not values:
        raise RlsError("--values must be a non-empty JSON object")
    result = check_update(
        dsn=args.dsn, table=args.table, where=args.where, values=values, role=args.role, claims=claims
    )
    print(update_as_json(result) if args.json else update_text(result))
    return 0 if result.allowed else 1


def _policies(args: argparse.Namespace) -> int:
    schema, table = _split_table(args.table)
    conn = connect(args.dsn)
    try:
        policies = load_policies(conn, schema, table)
    finally:
        conn.close()
    if args.json:
        import json

        print(
            json.dumps(
                [
                    {
                        "name": p.name,
                        "permissive": p.permissive,
                        "roles": p.roles,
                        "command": p.cmd,
                        "using": p.qual,
                        "with_check": p.with_check,
                    }
                    for p in policies
                ],
                indent=2,
            )
        )
        return 0
    if not policies:
        print(f"{schema}.{table} has no policies")
        return 0
    for p in policies:
        kind = "permissive" if p.permissive else "restrictive"
        print(f"{p.name}  {kind}  {p.cmd}  roles={','.join(p.roles)}")
        if p.qual:
            print(f"  using: {p.qual}")
        if p.with_check:
            print(f"  with check: {p.with_check}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="rls-why",
        description="Explain, per policy, why Postgres row-level security hides or blocks a row.",
    )
    parser.add_argument("--version", action="version", version=f"rls-why {__version__}")
    sub = parser.add_subparsers(dest="command_name", required=True)

    ex = sub.add_parser("explain", help="show which policy decides each row, as a given user")
    ex.add_argument("--dsn", required=True, help="postgres connection string")
    ex.add_argument("--table", required=True, help="schema.table")
    ex.add_argument("--role", default="authenticated", help="database role to act as")
    ex.add_argument("--sub", help="user id for request.jwt.claims->>'sub'")
    ex.add_argument("--claims", help="JSON claims to place in request.jwt.claims")
    ex.add_argument("--jwt", help="a JWT whose payload supplies the claims")
    ex.add_argument("--limit", type=int, default=50, help="rows to check (default 50)")
    ex.add_argument("--json", action="store_true", help="machine-readable output")
    ex.set_defaults(func=_explain)

    ins = sub.add_parser("check-insert", help="would this insert pass every WITH CHECK policy")
    ins.add_argument("--dsn", required=True, help="postgres connection string")
    ins.add_argument("--table", required=True, help="schema.table")
    ins.add_argument("--values", required=True, help="the row you are inserting, as JSON")
    ins.add_argument("--role", default="authenticated", help="database role to act as")
    ins.add_argument("--sub", help="user id for request.jwt.claims->>'sub'")
    ins.add_argument("--claims", help="JSON claims to place in request.jwt.claims")
    ins.add_argument("--jwt", help="a JWT whose payload supplies the claims")
    ins.add_argument("--json", action="store_true", help="machine-readable output")
    ins.set_defaults(func=_check_insert)

    mcp = sub.add_parser("mcp", help="run as an MCP server over stdio")
    mcp.add_argument("--dsn", help="default connection string (or set RLS_WHY_DSN)")
    mcp.set_defaults(func=_mcp)

    upd = sub.add_parser("check-update", help="would this update reach the row and pass its policies")
    upd.add_argument("--dsn", required=True, help="postgres connection string")
    upd.add_argument("--table", required=True, help="schema.table")
    upd.add_argument("--where", required=True, help="which row, as a SQL condition such as id = 1")
    upd.add_argument("--values", required=True, help="columns to set, as JSON")
    upd.add_argument("--role", default="authenticated", help="database role to act as")
    upd.add_argument("--sub", help="user id for request.jwt.claims->>'sub'")
    upd.add_argument("--claims", help="JSON claims to place in request.jwt.claims")
    upd.add_argument("--jwt", help="a JWT whose payload supplies the claims")
    upd.add_argument("--json", action="store_true", help="machine-readable output")
    upd.set_defaults(func=_check_update)

    pol = sub.add_parser("policies", help="list the policies on a table")
    pol.add_argument("--dsn", required=True)
    pol.add_argument("--table", required=True, help="schema.table")
    pol.add_argument("--json", action="store_true")
    pol.set_defaults(func=_policies)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except RlsError as exc:
        print(f"rls-why: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
