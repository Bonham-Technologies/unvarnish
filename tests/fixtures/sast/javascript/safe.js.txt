// The safe form of each flaw: no rule may report any line. The marks say what each covers.
const { execFile, spawn } = require("child_process");
const crypto = require("crypto");
const fs = require("fs");
const https = require("https");
const path = require("path");
const axios = require("axios");
const bcrypt = require("bcrypt");

const API_URL = process.env.API_URL;
const COLUMNS = { name: "name", date: "created_at" };
const HOSTS = new Set(["api.example.com"]);

app.get("/users", async (req, res) => {
  const { name, order } = req.query;
  await pool.query("SELECT * FROM users WHERE name = $1", [name]); // SAFE sql-injection
  await client.query({ text: "SELECT * FROM users WHERE name = $1", values: [name] }); // SAFE sql-injection
  await pool.query(`SELECT * FROM users LIMIT ${Number(req.query.limit)}`); // SAFE sql-injection
  await pool.query("SELECT * FROM users ORDER BY " + COLUMNS[req.query.sort]); // SAFE sql-injection
  await pool.query(sql`SELECT * FROM users WHERE name = ${name}`); // SAFE sql-injection
  if (!["asc", "desc"].includes(order)) {
    return res.status(400).end();
  }
  await pool.query("SELECT * FROM users ORDER BY name " + order); // SAFE sql-injection
  cache.get(req.query.key); // SAFE sql-injection
  res.end();
});

app.post("/convert", (req, res) => {
  execFile("convert", [req.body.file, "out.png"], done); // SAFE command-injection
  spawn("convert", [req.body.file, "out.png"]); // SAFE command-injection
  const match = /^(\w+)$/.exec(req.body.file); // SAFE command-injection
  res.json(match);
});

app.get("/calc", (req, res) => {
  const total = JSON.parse(req.query.expr); // SAFE code-injection
  eval("1 + 1"); // SAFE code-injection
  res.json(total);
});

app.post("/load", (req, res) => {
  const doc = JSON.parse(req.body.doc); // SAFE unsafe-deserialization
  yaml.load(req.body.doc); // SAFE unsafe-deserialization
  res.json(doc);
});

app.get("/files/:name", (req, res) => {
  fs.readFile(path.join("/srv/files", path.basename(req.params.name)), done); // SAFE path-traversal
  const target = path.resolve("/srv/files", req.params.name);
  if (!target.startsWith("/srv/files/")) {
    return res.status(404).end();
  }
  fs.createReadStream(target).pipe(res); // SAFE path-traversal
  res.sendFile(req.params.name, { root: "/srv/files" }); // SAFE path-traversal
});

app.get("/fetch", async (req, res) => {
  await fetch("https://api.example.com/users/" + req.query.name); // SAFE ssrf
  await fetch(`https://api.example.com/users/${req.query.name}`); // SAFE ssrf
  await axios.get(`${API_URL}/users/${req.query.name}`); // SAFE ssrf
  await axios.get(process.env.API_URL + "/users/" + req.query.name); // SAFE ssrf
  await axios.post("https://api.example.com/users", { name: req.body.name }); // SAFE ssrf
  const target = new URL(req.query.url);
  if (!HOSTS.has(target.hostname)) {
    return res.status(400).end();
  }
  await fetch(target); // SAFE ssrf
  res.end();
});

function verified(ca) {
  return new https.Agent({ ca, rejectUnauthorized: true }); // SAFE tls-verification-off
}

async function store(password, body) {
  crypto.createHash("sha1").update(body).digest("hex"); // SAFE weak-password-hash
  crypto.createHash("sha256").update(password).digest("hex"); // SAFE weak-password-hash
  return bcrypt.hash(password, 12); // SAFE weak-password-hash
}

app.post("/uploads", async (req, res) => {
  fs.readFile(req.file.path, done); // SAFE path-traversal
  await axios.get(`${config.api.url}/users/${req.body.name}`); // SAFE ssrf
  await client.get(`/users/${req.body.name}`); // SAFE ssrf
  await axios.get(`/users/${req.body.name}`); // SAFE ssrf
});
