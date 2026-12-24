"""The safe form of each flaw: no rule may report any line. The marks say what each line covers."""
import ast
import hashlib
import json
import os
import shlex
import ssl
import subprocess
from pathlib import Path
from urllib.parse import urlparse

import httpx
import requests
import yaml
from fastapi import Depends, FastAPI
from flask import Flask, abort, render_template, request, send_from_directory
from sqlalchemy import select, text
from werkzeug.security import generate_password_hash
from werkzeug.utils import secure_filename

app = Flask(__name__)
api = FastAPI()
API_BASE = os.environ["API_BASE"]
COLUMNS = {"name": "name", "date": "created_at"}
ALLOWED_HOSTS = {"api.example.com"}


@app.route("/users/<name>")
def users(name):
    cur.execute("SELECT * FROM users WHERE name = %s", (name,))  # SAFE sql-injection
    limit = int(request.args.get("limit", "10"))
    cur.execute(f"SELECT * FROM users LIMIT {limit}")  # SAFE sql-injection
    column = COLUMNS[request.args.get("sort", "name")]
    cur.execute("SELECT * FROM users ORDER BY " + column)  # SAFE sql-injection
    order = request.args.get("order")
    if order not in ("asc", "desc"):
        abort(400)
    cur.execute("SELECT * FROM users ORDER BY name " + order)  # SAFE sql-injection
    return User.objects.filter(name=name).first()


@api.get("/items/{item_id}")
def items(item_id: int, q: str, db: Session = Depends(get_db)):
    db.execute(text(f"SELECT * FROM items WHERE id = {item_id}"))  # SAFE sql-injection
    db.execute(text("SELECT * FROM items WHERE name = :q"), {"q": q})  # SAFE sql-injection
    return db.execute(select(Item).where(Item.name == q))  # SAFE sql-injection


@api.get("/me")
def me(user: User = Depends(current_user), db: Session = Depends(get_db)):
    return db.execute(text(f"SELECT * FROM items WHERE owner = {user.id}"))  # SAFE sql-injection


@app.route("/orders/<int:order_id>")
def order(order_id):
    return cur.execute(f"SELECT * FROM orders WHERE id = {order_id}")  # SAFE sql-injection


@app.post("/convert")
def convert():
    name = request.form["name"]
    subprocess.run(["convert", name, "out.png"], check=True)  # SAFE command-injection
    subprocess.run("convert " + shlex.quote(name), shell=True, check=True)  # SAFE command-injection
    os.system("uptime")  # SAFE command-injection
    return "ok"


@app.route("/calc")
def calc():
    ast.literal_eval(request.args["expr"])  # SAFE code-injection
    eval("1 + 1")  # SAFE code-injection
    return render_template("hello.html", name=request.args["name"])  # SAFE code-injection


@app.route("/load", methods=["POST"])
def load():
    json.loads(request.data)  # SAFE unsafe-deserialization
    yaml.load(request.data, Loader=yaml.SafeLoader)  # SAFE unsafe-deserialization
    return yaml.safe_load(request.data)  # SAFE unsafe-deserialization


@app.route("/files/<name>")
def files(name):
    open(os.path.join("/srv/files", secure_filename(name)))  # SAFE path-traversal
    open("/srv/files/" + os.path.basename(name))  # SAFE path-traversal
    target = (Path("/srv/files") / name).resolve()
    if not target.is_relative_to("/srv/files") or not target.exists():
        abort(404)
    target.read_text()  # SAFE path-traversal
    return send_from_directory("/srv/files", name)  # SAFE path-traversal


@app.route("/fetch")
def fetch():
    name = request.args["name"]
    requests.get("https://api.example.com/users/" + name, timeout=5)  # SAFE ssrf
    requests.get(f"https://api.example.com/users/{name}", timeout=5)  # SAFE ssrf
    requests.get(f"{API_BASE}/users/{name}", timeout=5)  # SAFE ssrf
    httpx.get("https://api.example.com/users", params={"q": name})  # SAFE ssrf
    url = request.args["url"]
    if urlparse(url).hostname not in ALLOWED_HOSTS:
        abort(400)
    return requests.get(url, timeout=5).text  # SAFE ssrf


def verified():
    requests.get("https://intranet.example/api", verify="/etc/ssl/ca.pem", timeout=5)  # SAFE tls-verification-off
    return ssl.create_default_context(cafile="/etc/ssl/ca.pem")  # SAFE tls-verification-off


def store(password, body, password_file):
    hashlib.md5(body).hexdigest()  # SAFE weak-password-hash
    hashlib.sha1(Path(password_file).name.encode())  # SAFE weak-password-hash
    hashlib.scrypt(password.encode(), salt=os.urandom(16), n=2**14, r=8, p=1)  # SAFE weak-password-hash
    return generate_password_hash(password)  # SAFE weak-password-hash


@app.post("/uploads")
def saved_upload():
    data, name = request.files["report"].read(), request.args["name"]
    digest = hashlib.sha256(data).hexdigest()
    open(f"/srv/reports/{digest}", "wb").write(data)  # SAFE path-traversal
    requests.get(f"{settings.api_url}/users/{name}", timeout=5)  # SAFE ssrf
    requests.get(f"http://localhost:{PORT}/users/{name}", timeout=5)  # SAFE ssrf


def cache_key(password, user):
    hashlib.md5(password.encode(), usedforsecurity=False)  # SAFE weak-password-hash
    return hashlib.md5(user.password_changed_at.encode())  # SAFE weak-password-hash
