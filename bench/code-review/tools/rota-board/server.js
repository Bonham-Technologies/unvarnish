// Rota board: who covers which support-desk shift.
const express = require("express");
const { execFile } = require("child_process");
const { requireLogin } = require("@intranet/session");
const store = require("./store");

const app = express();
app.use(express.json());
app.use(express.static("public"));

let version = "unknown";
execFile("git", ["rev-parse", "--short", "HEAD"], (err, stdout) => {
  if (!err) version = stdout.trim();
});

function today() {
  const d = new Date();
  const day = String(d.getDate()).padStart(2, "0");
  const month = String(d.getMonth() + 1).padStart(2, "0");
  return `${day}/${month}/${d.getFullYear()}`;
}

app.get("/api/shifts", requireLogin, (req, res) => {
  const upcoming = store.allShifts().filter((shift) => shift.date >= today());
  res.json({ version, shifts: upcoming });
});

app.post("/api/shifts", requireLogin, (req, res) => {
  const shift = store.addShift({ date: req.body.date, slot: req.body.slot, owner: req.user.id });
  res.status(201).json(shift);
});

app.post("/api/shifts/:id/notes", requireLogin, (req, res) => {
  const note = store.addNote(req.params.id, { author: req.user.id, text: req.body.text });
  if (!note) return res.status(404).json({ error: "no such shift" });
  res.status(201).json(note);
});

app.delete("/api/shifts/:id", requireLogin, (req, res) => {
  store.removeShift(req.params.id);
  res.status(204).end();
});

app.listen(process.env.PORT || 3000);
