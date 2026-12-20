// Draws the coming shifts and their notes.
const header = document.getElementById("header");
header.innerHTML = '<h1>Support rota</h1><p class="hint">Pick a shift to add a note.</p>';

async function load() {
  const res = await fetch("/api/shifts");
  const data = await res.json();
  const list = document.getElementById("shifts");
  list.textContent = "";
  for (const shift of data.shifts) {
    const item = document.createElement("li");
    item.textContent = `${shift.date} ${shift.slot}`;
    for (const note of shift.notes) {
      const p = document.createElement("p");
      p.innerHTML = note.text;
      item.appendChild(p);
    }
    list.appendChild(item);
  }
  document.getElementById("version").textContent = data.version;
}

load();
