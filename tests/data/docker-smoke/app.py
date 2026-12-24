"""A tiny tool for CI's image smoke run (UNVAR-80): enough for every phase to have input, and
one SQL injection for the bundled Opengrep rules to find (UNVAR-254)."""

import sqlite3
from pathlib import Path

from flask import Flask, request

app = Flask(__name__)
DATA_DIR = Path("/opt/app/data")


def list_reports() -> list[str]:
    """Names of the report files in the data folder, sorted."""
    return sorted(p.name for p in DATA_DIR.glob("*.csv"))


@app.route("/owner")
def owner() -> list:
    """Reports of one owner; the SQL is unsafe on purpose."""
    name = request.args.get("name", "")
    db = sqlite3.connect(DATA_DIR / "reports.db")
    return db.execute("SELECT id FROM reports WHERE owner = '" + name + "'").fetchall()


if __name__ == "__main__":
    print("\n".join(list_reports()))
