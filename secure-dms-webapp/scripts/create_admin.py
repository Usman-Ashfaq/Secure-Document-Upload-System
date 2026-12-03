"""Create the first administrator (admins cannot self-register through the API).

    python scripts/create_admin.py --username admin
"""
import argparse
import getpass
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from app import config, db, services  # noqa: E402
from app.errors import ServiceError  # noqa: E402


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--username", default="admin")
    ap.add_argument("--password", help="omit to be prompted (recommended)")
    args = ap.parse_args()
    pw = args.password or getpass.getpass("Admin password: ")
    config.init()
    db.init_db()
    conn = db.connect()
    try:
        print(services.register(conn, args.username, pw, role="admin"))
    except ServiceError as e:
        sys.exit(f"Error: {e.detail}")
    finally:
        conn.close()


if __name__ == "__main__":
    main()
