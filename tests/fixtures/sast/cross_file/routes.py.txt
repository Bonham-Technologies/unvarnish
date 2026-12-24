"""Request input read here reaches SQL in db.py: one finding must cite both places."""
from flask import Flask, request

import db

app = Flask(__name__)


@app.route("/users")
def users():
    name = request.args.get("name", "")
    return db.find_user(name)
