import json
import os
import pathlib

import pgserver
import pytest

from rls_why.engine import RlsError, check_insert, check_update, explain, load_claims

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


@pytest.fixture(scope="module")
def storage_dsn(tmp_path_factory):
    server = pgserver.get_server(tmp_path_factory.mktemp("pgstorage"))
    server.psql(FIXTURES.read_text())
    server.psql(pathlib.Path(__file__).with_name("fixtures_storage.sql").read_text())
    return server.get_uri()


def test_unrelated_bucket_policy_decides_the_upload(storage_dsn):
    """The failure in supabase/agent-skills#217: a blog upload denied by the logos policy."""
    result = check_insert(
        storage_dsn,
        "storage.objects",
        {"id": 1, "bucket_id": "blog", "name": "post/cover.png", "owner": "aaaaaaaa-0000-0000-0000-000000000001"},
        claims=claims(),
    )
    assert not result.allowed and not result.engine_allowed and result.agrees
    assert [c["policy"] for c in result.blockers] == ["logo_insert"]
    assert "permission denied for table users" in result.blockers[0]["error"]


def test_update_allowed_within_tenant(dsn):
    result = check_update(dsn, "public.orders", "id = 1", {"total": 200}, claims=claims())
    assert result.allowed and result.select_visible and result.agrees
    assert result.engine_rows == 1


def test_update_rejected_by_with_check(dsn):
    result = check_update(dsn, "public.orders", "id = 1", {"tenant_id": TENANT_B}, claims=claims())
    assert not result.allowed and result.agrees
    assert [c["policy"] for c in result.blockers] == ["update_own_tenant"]
    assert result.engine_rows == 0


def test_update_cannot_reach_invisible_row(dsn):
    result = check_update(dsn, "public.orders", "id = 3", {"total": 1}, claims=claims())
    assert not result.select_visible and not result.allowed and result.agrees


def test_like_patterns_and_named_subqueries_are_evaluated(dsn):
    """A LIKE pattern used to break evaluation, and a policy naming the table in a
    subquery could not be resolved at all. Both must now evaluate without error."""
    result = explain(dsn, "public.documents", claims=claims())
    assert result.agrees
    for row in result.rows:
        for check in row.checks:
            assert check["error"] is None, (row.values.get("id"), check)
    visible = sorted(r.values["id"] for r in result.rows if r.visible)
    assert visible == [1, 2, 3, 4]
    assert [r.values["id"] for r in result.rows if not r.visible] == [5]


def test_a_table_with_no_permissive_policy_says_so(dsn):
    """Restrictive policies can only narrow. With no permissive policy, every row is hidden,
    and the output has to say why instead of listing rows with no reason."""
    result = explain(dsn, "public.notes_only_restrictive", claims=claims())
    assert result.agrees
    assert not [r for r in result.rows if r.visible]
    assert any("No permissive" in note for note in result.notes), result.notes


def test_claims_are_set_per_claim_as_well_as_in_the_json_blob(dsn):
    """Older Supabase helpers read request.jwt.claim.<name>, so a policy written that way
    must see the same user the JSON claims describe."""
    result = explain(dsn, "public.legacy_claims", claims=claims())
    assert result.agrees
    visible = [r.values["id"] for r in result.rows if r.visible]
    assert visible == [1]
