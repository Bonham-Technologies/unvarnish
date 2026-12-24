"""Deliberately flawed: every line marked as a flaw must be reported by the named rule."""
import asyncio
import hashlib
import os
import pickle
import ssl
import subprocess
from pathlib import Path
from typing import Annotated

import aiohttp
import httpx
import requests
import yaml
from fastapi import Depends, FastAPI, Query
from fastapi.responses import FileResponse
from flask import Flask, render_template_string, request, send_file
from jinja2 import Template
from sqlalchemy import text

app = Flask(__name__)
api = FastAPI()


@app.route("/users/<name>")
def user_by_path(name):
    return conn.execute("SELECT * FROM users WHERE name = '" + name + "'")  # FLAW sql-injection


@app.route("/users")
def users():
    term = request.args.get("q", "")
    cur.execute(f"SELECT * FROM users WHERE name LIKE '%{term}%'")  # FLAW sql-injection
    cur.execute("SELECT * FROM users WHERE id = %s" % request.form["id"])  # FLAW sql-injection
    sql = "DELETE FROM users WHERE name = '{}'".format(request.json["name"])
    cur.execute(sql)  # FLAW sql-injection
    return "ok"


def order_view(request):
    column = request.GET.get("sort")
    return Order.objects.raw("SELECT * FROM orders ORDER BY " + column)  # FLAW sql-injection


@api.get("/items")
async def items(q: str, note: Annotated[str, Query()] = "", db: Session = Depends(get_db)):
    db.execute(text("SELECT * FROM items WHERE name = '" + q + "'"))  # FLAW sql-injection
    return await db.fetch(f"SELECT * FROM items WHERE note = '{note}'")  # FLAW sql-injection


@api.post("/login")
def login(user: LoginBody):
    conn.execute(f"SELECT * FROM users WHERE email = '{user.email}'")  # FLAW sql-injection
    return hashlib.sha1((SALT + user.password).encode()).hexdigest()  # FLAW weak-password-hash


@app.post("/convert")
def convert():
    name = request.form.get("name")
    os.system("convert " + name + " out.png")  # FLAW command-injection
    subprocess.run(f"convert {name} out.png", shell=True, check=True)  # FLAW command-injection
    subprocess.check_output(["bash", "-c", "convert " + name])  # FLAW command-injection
    os.popen("file " + request.headers["X-File"])  # FLAW command-injection
    return "ok"


@api.post("/ping")
async def ping(host: str):
    return await asyncio.create_subprocess_shell("ping -c1 " + host)  # FLAW command-injection


@app.route("/calc")
def calc():
    exec(request.data)  # FLAW code-injection
    page = "<h1>Hello " + request.args["name"] + "</h1>"
    Template(page).render()  # FLAW code-injection
    if request.args.get("page"):
        return render_template_string(page)  # FLAW code-injection
    return str(eval(request.args.get("expr")))  # FLAW code-injection


@app.route("/load", methods=["POST"])
def load():
    pickle.loads(request.get_data())  # FLAW unsafe-deserialization
    yaml.load(request.data, Loader=yaml.Loader)  # FLAW unsafe-deserialization
    return pickle.load(request.files["state"])  # FLAW unsafe-deserialization


@app.route("/files/<path:name>")
def files(name):
    with open(os.path.join("/srv/files", name)) as fh:  # FLAW path-traversal
        fh.read()
    if request.args.get("raw"):
        return (Path("/srv/files") / name).read_text()  # FLAW path-traversal
    return send_file("/srv/files/" + name)  # FLAW path-traversal


@api.get("/reports/{name}")
def report(name: str):
    return FileResponse(f"/srv/reports/{name}")  # FLAW path-traversal


@app.route("/fetch")
def fetch():
    url = request.args["url"]
    requests.get(url, timeout=5)  # FLAW ssrf
    httpx.get("https://" + request.args["host"] + "/status")  # FLAW ssrf
    return requests.post(f"http://{request.args['host']}/hook", timeout=5).text  # FLAW ssrf


@app.route("/mirror")
def mirror():
    session = requests.Session()
    return session.get(request.args["url"]).text  # FLAW ssrf


@api.get("/proxy")
async def proxy(url: str):
    async with aiohttp.ClientSession() as session:
        await session.get(url)  # FLAW ssrf
    async with httpx.AsyncClient() as client:
        return await client.get(url)  # FLAW ssrf


def unverified():
    requests.get("https://intranet.example/api", verify=False, timeout=5)  # FLAW tls-verification-off
    session = requests.Session()
    session.get("https://intranet.example/api", verify=False)  # FLAW tls-verification-off
    session.verify = False  # FLAW tls-verification-off
    httpx.Client(verify=False)  # FLAW tls-verification-off
    context = ssl.create_default_context()
    context.check_hostname = False  # FLAW tls-verification-off
    context.verify_mode = ssl.CERT_NONE  # FLAW tls-verification-off
    aiohttp.TCPConnector(ssl=False)  # FLAW tls-verification-off
    return ssl._create_unverified_context()  # FLAW tls-verification-off


def store(password, salt):
    hashlib.md5(password.encode()).hexdigest()  # FLAW weak-password-hash
    salted = salt + password
    hashlib.sha1(salted.encode("utf-8")).hexdigest()  # FLAW weak-password-hash
    digest = hashlib.sha1()
    digest.update(password.encode())  # FLAW weak-password-hash
    return hashlib.new("md5", request.form["password"].encode())  # FLAW weak-password-hash


def profile_hash(profile):
    return hashlib.md5(profile.password.encode())  # FLAW weak-password-hash
