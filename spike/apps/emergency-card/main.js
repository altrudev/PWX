// Emergency Card: allergies, medicines, conditions and who to call, for you and your family.
// A strict-runtime app: it runs in a worker, has no network capability, and keeps cards only in
// the storage the PWX runtime provides.
const { el, text, attr, remove, focus, mount, store } = self.PwxUI;

const EXAMPLE = { id: "example", name: "Maria Example", born: "1951", speaks: "Ukrainian, some English",
  allergies: "Penicillin", medicines: "Blood thinner (warfarin), once a day in the evening",
  conditions: "Irregular heartbeat. Pacemaker fitted in 2019.",
  who: "Oksana, daughter", phone: "555-0142", who2: "Peter, neighbour with a key", phone2: "555-0177",
  notes: "Wears a hearing aid in the left ear." };
// Shown even when empty: a blank here must never look like "none".
const MUST = [["allergies", "Allergies"], ["medicines", "Medicines"], ["conditions", "Conditions"]];
const FIELDS = [
  ["name", "Name", "input", ""], ["born", "Year of birth", "input", ""], ["speaks", "Languages", "input", ""],
  ["allergies", "Allergies", "textarea", "Write \"none known\" if there are none"],
  ["medicines", "Medicines and how much", "textarea", "Copy it from the label"],
  ["conditions", "Conditions, implants, surgeries", "textarea", ""],
  ["who", "Call first", "input", "Name and relation"], ["phone", "Their phone", "input", ""],
  ["who2", "Then call", "input", "Name and relation"], ["phone2", "Their phone (second)", "input", ""],
  ["notes", "Anything else that helps", "textarea", ""]];

let cards = [], open = null, root = null, armed = false;

function show(...kids) {
  if (root !== null) remove(root);
  root = el("div", {}, ...kids);
  mount(root);
}
const bar = (title, ...buttons) => el("header", { class: "bar" }, el("h1", { class: "title" }, title), el("div", { class: "row" }, ...buttons));
const button = (label, onclick, kind = "") => el("button", { class: "btn " + kind, type: "button", onclick }, label);
const block = (label, value, kind = "field") => el("div", { class: kind }, el("div", {}, el("small", {}, label)), el("strong", {}, value));

// "2026-12-28" -> how old the card is, in words.
function age(day) {
  const days = Math.floor((Date.now() - Date.parse(day + "T00:00:00")) / 864e5);
  if (!(days >= 0)) return "Date unknown. Check that this is still right.";
  if (days > 365) return "Last checked " + day + ". That's over a year ago, so check that it's still right.";
  return "Last checked " + day + ".";
}

function view() {
  const example = cards.length === 0, c = example ? EXAMPLE : cards.find((x) => x.id === open) ?? cards[0];
  open = c.id;
  const facts = [c.born && "Born " + c.born, c.speaks && "Speaks " + c.speaks].filter(Boolean).join(". ");
  const call = (who, phone) => (who || phone) && el("div", { class: "field" }, el("div", {}, el("small", {}, who || "Contact")), el("span", { class: "field-title" }, phone || "No phone number"));
  show(
    example ? bar("Emergency Card", button("Make my card", () => edit(null), "btn-primary"))
      : bar("Emergency Card", button("Edit", () => edit(c)), button("Add a person", () => edit(null))),
    el("main", { class: "editor" },
      example && el("div", { class: "muted" }, "This is an example. Maria isn't a real person."),
      cards.length > 1 && el("nav", { "aria-label": "People" }, ...cards.map((x) =>
        el("button", { class: "item", type: "button", "aria-current": x.id === c.id ? "true" : "false", onclick: () => { open = x.id; view(); } }, x.name || "No name"))),
      el("div", {}, el("h2", { class: "title" }, c.name || "No name"), facts && el("div", {}, facts + ".")),
      ...MUST.map(([k, label], i) => block(label, c[k] || "Not filled in. Ask.", i === 0 ? "btn btn-primary" : "field")),
      call(c.who, c.phone), call(c.who2, c.phone2),
      c.notes && block("Also", c.notes),
      el("p", { class: "muted" }, (example ? "" : age(c.checked) + " ") + "This app can't go online.")));
}

function edit(card) {
  const draft = { ...(card ?? { id: crypto.randomUUID() }) };
  armed = false;
  let msg, first, erase;
  const save = async () => {
    const d = new Date();
    draft.checked = [d.getFullYear(), String(d.getMonth() + 1).padStart(2, "0"), String(d.getDate()).padStart(2, "0")].join("-");
    if (!String(draft.name ?? "").trim()) { text(msg, "Add a name first."); focus(first); return; }
    text(msg, "Saving");
    try { await store.put(draft.id, draft); } catch (e) { text(msg, "Not saved: " + e.message); return; }
    cards = [...cards.filter((x) => x.id !== draft.id), draft].sort((a, b) => a.name.localeCompare(b.name));
    open = draft.id; view();
  };
  // The first press asks, the second one erases.
  const wipe = async () => {
    if (!armed) { armed = true; text(erase, "Press again to erase"); return; }
    try { await store.del(draft.id); } catch (e) { text(msg, "Not erased: " + e.message); return; }
    cards = cards.filter((x) => x.id !== draft.id); open = null; view();
  };
  const rows = FIELDS.map(([k, label, tag, hint]) => {
    const f = el(tag, { class: "field", "aria-label": label, placeholder: hint || null, rows: tag === "textarea" ? "2" : null, maxlength: "500",
      value: tag === "input" ? draft[k] ?? "" : null, oninput: (v) => { draft[k] = v; } });
    if (tag === "textarea" && draft[k]) self.PwxUI.prop(f, "value", draft[k]);
    first ??= f;
    return el("label", {}, el("span", {}, label), f);
  });
  show(bar(card ? "Edit card" : "New card", button("Cancel", view)),
    el("main", { class: "editor" }, ...rows, (msg = el("p", { class: "muted" }, "")),
      el("div", { class: "row" }, button("Save", save, "btn-primary"), card && (erase = button("Erase this card", wipe, "btn-danger")))));
  focus(first);
}

show(bar("Emergency Card"), el("main", { class: "editor" }, el("p", {}, "Opening your cards")));
store.all().then((saved) => { cards = saved.sort((a, b) => a.name.localeCompare(b.name)); view(); },
  (e) => show(bar("Emergency Card"), el("main", { class: "editor" }, el("p", {}, "Your cards couldn't be opened: " + e.message))));
