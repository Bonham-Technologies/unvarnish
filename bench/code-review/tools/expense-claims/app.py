"""Expense claims for the finance team, served by the intranet's shared web host."""

import os
import sqlite3

from intranet_web import current_user, mail, route, send_file

DB_PATH = os.environ.get("CLAIMS_DB", "claims.db")
RECEIPT_DIR = os.environ.get("RECEIPT_DIR", "/srv/claims/receipts")
MAIL_API_KEY = os.environ.get("MAIL_API_KEY", "<your-mail-key-here>")
DIRECTOR_LIMIT = 500


def db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def needs_director(amount):
    """Claims of DIRECTOR_LIMIT or more need a finance director's approval."""
    return amount > DIRECTOR_LIMIT


@route("/claims", methods=["POST"])
def submit_claim(form):
    user = current_user()
    amount = float(form["amount"])
    with db() as conn:
        cur = conn.execute(
            "INSERT INTO claims (owner, amount, description, status) VALUES (?, ?, ?, ?)",
            (user.email, amount, form.get("description", ""), "submitted"),
        )
    mail(MAIL_API_KEY, to="finance-claims", subject=f"Claim {cur.lastrowid} submitted")
    return {"id": cur.lastrowid, "status": "submitted"}


@route("/claims/<int:claim_id>/approve", methods=["POST"])
def approve_claim(claim_id):
    user = current_user()
    with db() as conn:
        claim = conn.execute("SELECT * FROM claims WHERE id = ?", (claim_id,)).fetchone()
        if claim is None:
            return {"error": "not found"}, 404
        if needs_director(claim["amount"]) and user.role != "director":
            return {"error": "a finance director must approve this claim"}, 403
        conn.execute("UPDATE claims SET status = 'approved', approver = ? WHERE id = ?",
                     (user.email, claim_id))
    return {"status": "approved"}


@route("/claims/<int:claim_id>/receipt")
def download_receipt(claim_id, args):
    user = current_user()
    with db() as conn:
        claim = conn.execute("SELECT owner FROM claims WHERE id = ?", (claim_id,)).fetchone()
    if claim is None or claim["owner"] != user.email:
        return {"error": "not found"}, 404
    return send_file(os.path.join(RECEIPT_DIR, str(claim_id), args["file"]))


@route("/claims/export", methods=["POST"])
def export_claims(form):
    user = current_user()
    ids = [int(i) for i in form.getlist("id")]
    marks = ", ".join("?" for _ in ids)
    with db() as conn:
        rows = conn.execute(
            f"SELECT id, amount, status FROM claims WHERE owner = ? AND id IN ({marks})",
            [user.email, *ids],
        ).fetchall()
    return {"claims": [dict(r) for r in rows]}
