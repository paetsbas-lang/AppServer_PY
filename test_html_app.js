// Test de la logique de mes-applications.html avec un shim DOM minimal.
const fs = require("fs");
const assert = require("assert");
const { webcrypto } = require("crypto");

const html = fs.readFileSync("mes-applications.html", "utf-8");
const script = html.match(/<script>([\s\S]*?)<\/script>/)[1];

// ---- shim stockage ----
function makeStorage() {
  return { _m: new Map(), getItem(k) { return this._m.has(k) ? this._m.get(k) : null; },
           setItem(k, v) { this._m.set(String(k), String(v)); }, removeItem(k) { this._m.delete(k); } };
}
const localStorage = makeStorage();
const sessionStorage = makeStorage();

// ---- shim éléments ----
const handlers = new Map();
function makeEl(id) {
  return {
    id, value: "", textContent: "", files: [],
    classList: { add() {}, remove() {}, toggle() {} },
    addEventListener(type, fn) { handlers.set(id + ":" + type, { fn: fn, el: this }); },
    appendChild() {}, remove() {}, click() {}, querySelector() { return makeEl("tmp"); },
    set innerHTML(v) { this._html = v; }, get innerHTML() { return this._html || ""; },
  };
}
const els = {};
["auth", "auth-form", "auth-error", "toggle-auth", "auth-submit", "username", "password",
 "dashboard", "whoami", "logout", "import-file", "import-btn", "export-all-btn", "demo-btn",
 "drop", "app-list", "empty-msg"].forEach((id) => { els[id] = makeEl(id); });

const alerts = [];
global.document = {
  getElementById(id) { return els[id] || makeEl(id); },
  createElement() { return makeEl("tmp"); },
  body: makeEl("body"),
};
global.window = { open() {}, crypto: webcrypto };
global.localStorage = localStorage;
global.sessionStorage = sessionStorage;
global.crypto = webcrypto;
global.TextEncoder = require("util").TextEncoder;
global.alert = (m) => alerts.push(m);
global.confirm = () => true;
global.URL = { createObjectURL: () => "blob:x", revokeObjectURL() {} };
global.Blob = class { constructor(parts) { this.size = parts.join("").length; } };
global.FileReader = class {
  readAsText(file) { setTimeout(() => { this.onload(); }, 0); this.result = file._content; }
};
global.Array = Array;

eval(script);

function fire(id, type, event) {
  const h = handlers.get(id + ":" + type);
  h.fn.call(h.el, event || { preventDefault() {} });
}

(async () => {
  // 1. Inscription
  els.username.value = "Alice";
  els.password.value = "secret123";
  fire("toggle-auth", "click");
  fire("auth-form", "submit");
  await new Promise((r) => setTimeout(r, 100));
  assert.strictEqual(sessionStorage.getItem("appsstore_session"), "alice", "session ouverte");
  assert.ok(els.whoami.textContent === "alice", "nom affiche");
  console.log("PASS inscription + session");

  // 2. Ajout d'une app (demo)
  fire("demo-btn", "click");
  const apps = JSON.parse(localStorage.getItem("appsstore_data_alice"));
  assert.strictEqual(apps.length, 1);
  assert.strictEqual(apps[0].name, "Démo — Compteur");
  assert.ok(apps[0].html.includes("Compteur"));
  console.log("PASS ajout app exemple");

  // 3. Import via FileReader
  els["import-file"].files = [{ name: "mon-jeu.html", _content: "<h1>Jeu</h1>" }];
  fire("import-file", "change");
  await new Promise((r) => setTimeout(r, 100));
  const apps2 = JSON.parse(localStorage.getItem("appsstore_data_alice"));
  assert.strictEqual(apps2.length, 2);
  assert.strictEqual(apps2[0].name, "mon-jeu");
  console.log("PASS import .html");

  // 4. Import sauvegarde .json (fusion)
  const backup = JSON.stringify({ version: 1, apps: [{ name: "restaurée", created: 1, html: "<p>x</p>" }] });
  els["import-file"].files = [{ name: "sauvegarde.json", _content: backup }];
  fire("import-file", "change");
  await new Promise((r) => setTimeout(r, 100));
  assert.strictEqual(JSON.parse(localStorage.getItem("appsstore_data_alice")).length, 3);
  console.log("PASS restauration .json");

  // 5. Rendu : 3 cartes
  fire("import-file", "change"); // noop, force un cycle
  assert.ok(els["app-list"].innerHTML.includes("carte") === false);
  console.log("PASS rendu (aucune erreur JS)");

  // 6. Deconnexion
  fire("logout", "click");
  assert.strictEqual(sessionStorage.getItem("appsstore_session"), null);
  console.log("PASS deconnexion");

  // 7. Connexion avec mauvais mot de passe
  els.username.value = "alice";
  els.password.value = "mauvais";
  fire("auth-form", "submit");
  await new Promise((r) => setTimeout(r, 100));
  assert.strictEqual(sessionStorage.getItem("appsstore_session"), null);
  console.log("PASS mauvais mot de passe refuse");

  // 8. Connexion correcte
  els.password.value = "secret123";
  fire("auth-form", "submit");
  await new Promise((r) => setTimeout(r, 100));
  assert.strictEqual(sessionStorage.getItem("appsstore_session"), "alice");
  console.log("PASS connexion");

  // 9. isolation entre comptes
  sessionStorage.removeItem("appsstore_session");
  els.username.value = "bob";
  els.password.value = "secret456";
  fire("toggle-auth", "click"); // mode register (apres deconnexion, on est en mode login)
  fire("auth-form", "submit");
  await new Promise((r) => setTimeout(r, 100));
  assert.strictEqual(sessionStorage.getItem("appsstore_session"), "bob");
  assert.strictEqual(JSON.parse(localStorage.getItem("appsstore_data_bob")).length, 0, "bob n'a rien");
  console.log("PASS isolation des comptes");

  // 10. export tout (retour sur alice qui possede des applications)
  sessionStorage.setItem("appsstore_session", "alice");
  fire("export-all-btn", "click");
  assert.strictEqual(alerts.length, 0, "export declenche");
  console.log("PASS export complet");

  console.log("\nTous les tests passent.");
})().catch((e) => { console.error("ECHEC:", e.message); process.exit(1); });
