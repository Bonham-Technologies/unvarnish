// The rota lives in memory; the board is rebuilt from the week's plan each Monday.
const shifts = new Map();
let nextId = 1;

function allShifts() {
  return [...shifts.values()];
}

function addShift({ date, slot, owner }) {
  const shift = { id: String(nextId++), date, slot, owner, notes: [] };
  shifts.set(shift.id, shift);
  return shift;
}

function addNote(shiftId, note) {
  const shift = shifts.get(shiftId);
  if (!shift) return null;
  shift.notes.push(note);
  return note;
}

function removeShift(id) {
  shifts.delete(id);
}

module.exports = { allShifts, addShift, addNote, removeShift };
