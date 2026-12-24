// Deliberately flawed: every line marked as a flaw must be reported by the named rule.
const express = require("express");
const { exec, spawn } = require("child_process");
const childProcess = require("child_process");
const crypto = require("crypto");
const fs = require("fs");
const https = require("https");
const path = require("path");
const vm = require("vm");
const axios = require("axios");
const serialize = require("node-serialize");

const app = express();

app.get("/users", async (req, res) => {
  const { name } = req.query;
  await pool.query("SELECT * FROM users WHERE name = '" + name + "'"); // FLAW sql-injection
  await pool.query(`SELECT * FROM users WHERE id = ${req.params.id}`); // FLAW sql-injection
  await client.query({ text: `SELECT * FROM users WHERE name = '${name}'` }); // FLAW sql-injection
  db.all("SELECT * FROM users ORDER BY " + req.query.sort, done); // FLAW sql-injection
  const rows = await knex.raw(`SELECT * FROM users WHERE name = '${name}'`); // FLAW sql-injection
  res.json(rows);
});

app.post("/convert", (req, res) => {
  const file = req.body.file;
  exec("convert " + file + " out.png", done); // FLAW command-injection
  childProcess.execSync(`convert ${file} out.png`); // FLAW command-injection
  spawn("convert " + file, { shell: true }); // FLAW command-injection
  spawn("sh", ["-c", "convert " + file]); // FLAW command-injection
  res.end();
});

app.get("/calc", (req, res) => {
  const total = eval(req.query.expr); // FLAW code-injection
  const fn = new Function("x", req.body.code); // FLAW code-injection
  vm.runInNewContext(req.body.code, {}); // FLAW code-injection
  res.json({ total, fn });
});

app.post("/load", (req, res) => {
  const profile = serialize.unserialize(req.cookies.profile); // FLAW unsafe-deserialization
  const doc = yaml.load(req.body, { schema: yaml.DEFAULT_FULL_SCHEMA }); // FLAW unsafe-deserialization
  res.json({ profile, doc });
});

app.get("/files/:name", (req, res) => {
  const target = path.join("/srv/files", req.params.name);
  fs.readFile(target, done); // FLAW path-traversal
  fs.createReadStream("/srv/files/" + req.query.name).pipe(res); // FLAW path-traversal
  res.sendFile(target); // FLAW path-traversal
});

app.get("/fetch", async (req, res) => {
  const url = req.query.url;
  await fetch(url); // FLAW ssrf
  await axios.get(`http://${req.query.host}/status`); // FLAW ssrf
  await axios({ method: "post", url: url }); // FLAW ssrf
  https.get("https://" + req.query.host + "/", done); // FLAW ssrf
  res.end();
});

router.get("/koa", async (ctx) => {
  ctx.body = await fetch(ctx.query.url); // FLAW ssrf
});

function unverified() {
  process.env.NODE_TLS_REJECT_UNAUTHORIZED = "0"; // FLAW tls-verification-off
  return new https.Agent({ keepAlive: true, rejectUnauthorized: false }); // FLAW tls-verification-off
}

function store(password, salt) {
  crypto.createHash("md5").update(password).digest("hex"); // FLAW weak-password-hash
  crypto.createHash("sha1").update(salt + password).digest("hex"); // FLAW weak-password-hash
  const hash = crypto.createHash("sha1");
  hash.update(password); // FLAW weak-password-hash
  return md5(req.body.password); // FLAW weak-password-hash
}

app.post("/uploads", async (req, res) => {
  fs.readFile("/srv/uploads/" + req.file.originalname, done); // FLAW path-traversal
  require("child_process").execSync("convert " + req.body.name); // FLAW command-injection
  await fetch("//" + req.body.host); // FLAW ssrf
});
