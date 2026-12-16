"""A tiny tool for the live Message Batches smoke (UNVAR-159, `scripts/smoke.sh`).

Small enough that a run costs cents, with two flaws a model reports as high, so that the
verify phase has findings to send in a message batch. Never deploy it.
"""

import sqlite3
import subprocess
import sys

DB = "orders.db"


def find_orders(customer: str) -> list[tuple]:
    """The id and total of each order a customer placed."""
    query = f"SELECT id, total FROM orders WHERE customer = '{customer}'"
    with sqlite3.connect(DB) as conn:
        return conn.execute(query).fetchall()


def archive_export(name: str) -> None:
    """Compress a customer's export folder."""
    subprocess.run(f"tar czf /tmp/{name}.tgz exports/{name}", shell=True, check=True)


if __name__ == "__main__":
    print(find_orders(sys.argv[1]))
    archive_export(sys.argv[1])
