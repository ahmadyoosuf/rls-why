from __future__ import annotations

import json
from typing import Any

from .engine import Explanation, InsertCheck, UpdateCheck


def _short(value: Any, width: int = 80) -> str:
    text = value if isinstance(value, str) else json.dumps(value, default=str)
    return text if len(text) <= width else text[: width - 1] + "…"


def _row_label(values: dict[str, Any]) -> str:
    for key in ("id", "uuid", "slug", "name"):
        if key in values:
            return f"{key}={_short(values[key], 24)}"
    return ""


def _verdict(agrees: bool) -> str:
    return "check: explanation matches Postgres" if agrees else "check: explanation does NOT match Postgres"


def text(explanation: Explanation) -> str:
    e = explanation
    sub = e.claims.get("sub")
    lines = [f"{e.schema}.{e.table}  role={e.role}" + (f"  sub={sub}" if sub else "")]

    if not e.rls_enabled:
        lines.append("RLS is not enabled on this table. Nothing is filtered.")
        return "\n".join(lines)

    visible = len(e.rows) - len(e.hidden)
    lines.append(f"{len(e.rows)} rows checked, {visible} visible, {len(e.hidden)} hidden")
    if e.forced:
        lines.append("RLS is forced on the table owner.")
    lines.append("")

    width = max([len(r.ctid) for r in e.rows] + [4])
    for row in e.rows:
        verdict = "allow" if row.visible else "deny"
        names = ", ".join(c["policy"] for c in (row.passed_policies() if row.visible else row.failed_policies()))
        lines.append(f"{row.ctid:<{width}}  {verdict:<5}  {_row_label(row.values):<24} {names}")
        if row.visible:
            continue
        for check in row.failed_policies():
            mark = "permissive" if check["permissive"] else "restrictive"
            lines.append(f"{'':<{width}}  {'':<5}  {check['policy']} ({mark}): {_short(check['expression'] or 'true')}")
            if check["error"]:
                lines.append(f"{'':<{width}}  {'':<5}  could not be evaluated: {check['error']}")

    if e.hidden:
        blockers: dict[str, int] = {}
        for row in e.hidden:
            for check in row.failed_policies():
                blockers[check["policy"]] = blockers.get(check["policy"], 0) + 1
        if blockers:
            lines.append("")
            lines.append("blocked by: " + ", ".join(f"{name} ({count} rows)" for name, count in blockers.items()))

    if e.notes:
        lines.append("")
        lines.extend(f"note: {note}" for note in e.notes)

    lines.append("")
    lines.append(_verdict(e.agrees))
    return "\n".join(lines)


def insert_text(result: InsertCheck) -> str:
    verdict = "allowed" if result.allowed else "rejected"
    lines = [f"{result.schema}.{result.table}  role={result.role}  insert {verdict}"]
    if result.checks:
        lines.append("")
    for check in result.checks:
        state = "pass" if check["passed"] else "fail"
        lines.append(f"{state}  {check['policy']}: {_short(check['expression'] or 'true')}")
        if check["error"]:
            lines.append(f"      could not be evaluated: {check['error']}")
    if result.notes:
        lines.append("")
        lines.extend(f"note: {note}" for note in result.notes)
    lines.append("")
    lines.append(_verdict(result.agrees))
    return "\n".join(lines)


def as_json(explanation: Explanation) -> str:
    e = explanation
    payload = {
        "table": f"{e.schema}.{e.table}",
        "role": e.role,
        "command": e.command,
        "claims": e.claims,
        "rls": {"enabled": e.rls_enabled, "forced": e.forced, "owner": e.owner},
        "policies": [
            {
                "name": p.name,
                "permissive": p.permissive,
                "roles": p.roles,
                "command": p.cmd,
                "using": p.qual,
                "with_check": p.with_check,
            }
            for p in e.policies
        ],
        "rows": [
            {"ctid": r.ctid, "values": r.values, "visible": r.visible, "checks": r.checks} for r in e.rows
        ],
        "agrees": e.agrees,
        "notes": e.notes,
    }
    return json.dumps(payload, indent=2, default=str)


def insert_as_json(result: InsertCheck) -> str:
    payload = {
        "table": f"{result.schema}.{result.table}",
        "role": result.role,
        "command": "INSERT",
        "values": result.values,
        "allowed": result.allowed,
        "engine_allowed": result.engine_allowed,
        "checks": result.checks,
        "agrees": result.agrees,
        "notes": result.notes,
    }
    return json.dumps(payload, indent=2, default=str)


def update_text(result: UpdateCheck) -> str:
    verdict = "allowed" if result.allowed else "rejected"
    lines = [f"{result.schema}.{result.table}  role={result.role}  update {verdict}"]
    lines.append(f"row: {result.where}" + ("" if result.row_found else "  (no such row)"))
    if result.row_found:
        lines.append(f"visible to this user: {'yes' if result.select_visible else 'no'}")
    lines.append("")
    for check in result.using_checks + result.check_checks:
        state = "pass" if check["passed"] else "fail"
        lines.append(f"{state}  {check['policy']} ({check['kind']}): {_short(check['expression'] or 'true')}")
        if check["error"]:
            lines.append(f"      could not be evaluated: {check['error']}")
    if result.notes:
        lines.append("")
        lines.extend(f"note: {note}" for note in result.notes)
    if result.engine_rows is not None:
        lines.append("")
        lines.append(f"postgres updated {result.engine_rows} row(s)")
    lines.append("")
    lines.append(_verdict(result.agrees))
    return "\n".join(lines)


def update_as_json(result: UpdateCheck) -> str:
    payload = {
        "table": f"{result.schema}.{result.table}",
        "role": result.role,
        "command": "UPDATE",
        "where": result.where,
        "values": result.values,
        "row_found": result.row_found,
        "select_visible": result.select_visible,
        "using": result.using_checks,
        "with_check": result.check_checks,
        "allowed": result.allowed,
        "engine_rows": result.engine_rows,
        "agrees": result.agrees,
        "notes": result.notes,
    }
    return json.dumps(payload, indent=2, default=str)
