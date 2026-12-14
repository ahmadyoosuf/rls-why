import json
import os
import pathlib

import pgserver
import pytest

from rls_why.engine import RlsError, check_insert, explain, load_claims

FIXTURES = pathlib.Path(__file__).with_name("fixtures.sql")
TENANT_A = "11111111-1111-1111-1111-111111111111"
TENANT_B = "22222222-2222-2222-2222-222222222222"


@pytest.fixture(scope="module")
def dsn(tmp_path_factory):
    server = pgserver.get_server(tmp_path_factory.mktemp("pg"))
    server.psql(FIXTURES.read_text())
    return server.get_uri()


def claims(org=TENANT_A, email="ahmad@acme.test", sub="aaaaaaaa-0000-0000-0000-000000000001"):
    return {"sub": sub, "role": "authenticated", "org": org, "email": email}


def test_tenant_policies_decide_each_row(dsn):
    result = explain(dsn, "public.orders", claims=claims())
    assert result.agrees
    visible = sorted(json.dumps(r.values["id"]) for r in result.rows if r.visible)
    assert visible == ["1", "2", "4"]


def test_the_leak_is_named(dsn):
    result = explain(dsn, "public.orders", claims=claims())
    row_four = next(r for r in result.rows if r.values["id"] == 4)
    assert row_four.visible
    assert [c["policy"] for c in row_four.checks if c["passed"]] == ["own_row"]


def test_other_tenant_row_is_hidden_by_name(dsn):
    result = explain(dsn, "public.orders", claims=claims())
    row_three = next(r for r in result.rows if r.values["id"] == 3)
    assert not row_three.visible
    assert {c["policy"] for c in row_three.failed_policies()} == {"own_row", "tenant_read"}


def test_no_claims_sees_nothing(dsn):
    result = explain(dsn, "public.orders", claims={"role": "authenticated"})
    assert result.agrees
    assert not any(r.visible for r in result.rows)


def test_table_without_policies_denies(dsn):
    result = explain(dsn, "public.notes", claims=claims())
    assert result.agrees
    assert not any(r.visible for r in result.rows)
    assert any("No SELECT policy" in note for note in result.notes)


def test_insert_passes_with_matching_tenant(dsn):
    result = check_insert(
        dsn,
        "public.orders",
        {"id": 10, "tenant_id": TENANT_A, "email": "new@acme.test", "total": 5},
        claims=claims(),
    )
    assert result.allowed and result.engine_allowed and result.agrees


def test_insert_rejected_for_other_tenant(dsn):
    result = check_insert(
        dsn,
        "public.orders",
        {"id": 11, "tenant_id": TENANT_B, "email": "new@acme.test", "total": 5},
        claims=claims(),
    )
    assert not result.allowed and not result.engine_allowed and result.agrees
    assert [c["policy"] for c in result.blockers] == ["write_own_tenant"]


def test_insert_rejected_when_no_insert_policy(dsn):
    result = check_insert(dsn, "public.notes", {"id": 2, "body": "x"}, claims=claims())
    assert not result.allowed and result.agrees


def test_jwt_claims_are_read(dsn):
    import base64

    payload = base64.urlsafe_b64encode(json.dumps(claims()).encode()).decode().rstrip("=")
    token = f"header.{payload}.sig"
    assert load_claims(None, None, token)["org"] == TENANT_A


def test_bad_table_is_reported(dsn):
    with pytest.raises(RlsError):
        explain(dsn, "public.missing", claims=claims())
