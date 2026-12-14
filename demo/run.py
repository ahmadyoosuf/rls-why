"""Spin up a throwaway Postgres, load the demo schema, run the three commands."""
import os
import subprocess
import sys
import tempfile

import pgserver

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
CLAIMS = (
    '{"role":"authenticated","org":"11111111-1111-1111-1111-111111111111",'
    '"email":"ahmad@acme.test","sub":"aaaaaaaa-0000-0000-0000-000000000001"}'
)


def main() -> int:
    server = pgserver.get_server(tempfile.mkdtemp(prefix="rls-why-demo-"))
    server.psql(open(os.path.join(HERE, "schema.sql")).read())
    dsn = server.get_uri()
    commands = [
        ["explain", "--dsn", dsn, "--table", "public.orders", "--claims", CLAIMS],
        ["check-insert", "--dsn", dsn, "--table", "public.orders", "--claims", CLAIMS,
         "--values", '{"id":9,"tenant_id":"22222222-2222-2222-2222-222222222222","total":5}'],
        ["check-update", "--dsn", dsn, "--table", "public.orders", "--claims", CLAIMS,
         "--where", "id = 1", "--values", '{"tenant_id":"22222222-2222-2222-2222-222222222222"}'],
    ]
    for command in commands:
        print(f"$ rls-why {' '.join(command[:5])} ...\n", flush=True)
        subprocess.run([sys.executable, "-m", "rls_why.cli", *command], cwd=ROOT, check=False)
        print()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
