const $ = id => document.getElementById(id);
const SKIP_DIRS = new Set(["node_modules", ".git"]);
const SEVERITY = ["critical", "high", "medium", "low"];
let started, total = 0;

function el(tag, attrs = {}, ...kids) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) k.startsWith("on") ? e.addEventListener(k.slice(2), v) : e.setAttribute(k, v);
  e.append(...kids);
  return e;
}
const plural = (n, one) => `${n.toLocaleString()} ${one}${n === 1 ? "" : "s"}`;
function size(n) {
  for (const [u, s] of [["GB", 1 << 30], ["MB", 1 << 20], ["KB", 1 << 10]]) if (n >= s) return (n / s).toFixed(n >= 10 * s ? 0 : 1) + " " + u;
  return n + " B";
}
const shown = path => path.replace(/^\/\d+\//, "");

// The worker starts from a blob so that it inherits this page's content
// security policy, which blocks requests to any other site.
let module, source;
async function boot() {
  const get = async url => {
    const r = await fetch(url);
    if (!r.ok) throw new Error(`${url}: ${r.status}`);
    return r;
  };
  const [exec, code, wasm] = await Promise.all([
    get("wasm_exec.js").then(r => r.text()),
    get("worker.js").then(r => r.text()),
    get("agentleak.wasm").then(r => r.arrayBuffer()),
  ]);
  source = URL.createObjectURL(new Blob([exec, "\n", code], { type: "text/javascript" }));
  module = await WebAssembly.compile(wasm);
  startWorkers();
}

// Each worker scans its own share of the files.
let pool = [];
function startWorkers() {
  for (const p of pool) p.worker.terminate();
  pool = Array.from({ length: Math.min(navigator.hardwareConcurrency || 2, 6) }, () => {
    const p = { worker: new Worker(source), up: false, bytes: 0, report: null };
    p.worker.onmessage = ({ data }) => {
      if (data.type === "ready") { p.up = true; if (pool.every(x => x.up)) ready(data.info); }
      if (data.type === "progress") { p.bytes = data.bytes; progress(pool.reduce((n, x) => n + x.bytes, 0)); }
      if (data.type === "done") { p.report = data.report; if (pool.every(x => x.report)) show(merge(pool.map(x => x.report))); }
    };
    p.worker.onerror = e => broken(`The scanner stopped: ${e.message || "unknown error"}. Reload the page to try again.`);
    p.worker.postMessage({ module });
    return p;
  });
}
function share(files) {
  const shares = pool.map(() => ({ size: 0, files: [] }));
  for (const f of files.toSorted((a, b) => b.file.size - a.file.size)) {
    const s = shares.reduce((a, b) => (b.size < a.size ? b : a));
    s.files.push(f);
    s.size += f.file.size;
  }
  pool.forEach((p, i) => { p.bytes = 0; p.report = null; p.worker.postMessage({ files: shares[i].files }); });
}
function merge(reports) {
  const out = { leaks: [], unread: [], scanned: 0, bytes: 0, logins: 0 }, seen = new Map();
  for (const r of reports) {
    if (r.error) out.error = r.error;
    for (const k of ["scanned", "bytes", "logins"]) out[k] += r[k] || 0;
    out.unread.push(...r.unread || []);
    for (const l of r.leaks || []) {
      const m = seen.get(l.fingerprint);
      if (!m) { seen.set(l.fingerprint, l); out.leaks.push(l); continue; }
      m.occurrences += l.occurrences;
      m.agents = [...new Set([...m.agents, ...l.agents])].sort();
      m.files.push(...l.files);
    }
  }
  out.leaks.sort((a, b) => SEVERITY.indexOf(a.severity) - SEVERITY.indexOf(b.severity) || b.occurrences - a.occurrences);
  return out;
}
function stop() {
  for (const b of document.querySelectorAll("[data-pick]")) b.disabled = true;
  $("status").textContent = "Loading the scanner…";
  startWorkers();
}
function broken(msg) {
  $("status").textContent = "Not working";
  $("error").textContent = msg;
  view("pick");
}
function view(name) {
  for (const v of ["pick", "busy", "report"]) $(v).hidden = v !== name;
}

let paths = [];
function ready(info) {
  $("status").textContent = "Ready. Works offline from here.";
  for (const b of document.querySelectorAll("[data-pick]")) b.disabled = false;
  $("rules").textContent = `${info.rules} key types`;
  if (paths.length) return;
  // Agents that keep their chats in a folder of text files; the rest need the command line.
  paths = info.agents.flatMap(a => {
    const p = a.paths.find(p => /^~\/\.[^/]+\/[^*]+$/.test(p));
    return p ? [{ name: a.name, path: p }] : [];
  });
  paths.sort((a, b) => (b.name === "Claude Code") - (a.name === "Claude Code"));
  $("agent").replaceChildren(...paths.map((a, i) => el("option", { value: i }, a.name)));
  showPath();
}
function showPath() {
  const p = paths[$("agent").value].path;
  $("path").textContent = /Win/.test(navigator.userAgent) ? p.replace("~", "%USERPROFILE%").replaceAll("/", "\\") : p;
}

// Picking ~/.claude/projects only tells the page "projects". When that is the
// folder shown above the button, put the rest back so the agent is recognised.
function fullPath(path) {
  const known = paths[$("agent").value]?.path.slice(2), root = path.split("/")[0];
  return known && path.includes("/") && known.endsWith("/" + root) ? known + path.slice(root.length) : path;
}
function scan(files) {
  files = files.filter(f => f.file.size > 0 && !f.path.split("/").some(d => SKIP_DIRS.has(d)));
  if (!files.length) return void ($("error").textContent = "There are no files with text in there. Pick the folder shown above.");
  $("error").textContent = "";
  total = files.reduce((n, f) => n + f.file.size, 0);
  started = performance.now();
  view("busy");
  $("busy-title").textContent = `Reading ${plural(files.length, "file")}`;
  progress(0);
  share(files.map((f, i) => ({ path: `/${i}/${fullPath(f.path)}`, file: f.file })));
}
function progress(bytes) {
  $("bar").max = total || 1;
  $("bar").value = Math.min(bytes, total);
  $("busy-text").textContent = `${size(Math.min(bytes, total))} of ${size(total)}`;
}

function show(r) {
  if (r.error) return broken(r.error);
  const n = r.leaks.length, files = new Set(r.leaks.flatMap(l => l.files)).size;
  const secs = (performance.now() - started) / 1000;
  $("headline").className = n ? "bad" : "";
  $("headline").textContent = n ? `${plural(n, "secret")} saved in your logs` : r.scanned ? "No keys found" : "Nothing could be checked";
  $("lede").textContent = n
    ? `In ${plural(files, "file")}. Revoke each key with its provider first, then clean the logs.`
    : r.scanned ? "None of these files hold a key type that agentleak knows. Other secrets, such as a password on its own, can still be there." : "See the files below.";
  $("facts").textContent = `${plural(r.scanned, "file")} · ${size(r.bytes)} · ${secs < 0.1 ? "under 0.1" : secs.toFixed(1)} s`
    + (r.logins ? ` · ${plural(r.logins, "login file")} skipped` : "");
  $("rows").replaceChildren(...r.leaks.map(l => el("details", {},
    el("summary", {},
      el("span", { class: `sev ${l.severity}` }, l.severity),
      el("span", { class: "secret" }, el("strong", {}, l.name), el("code", {}, l.masked)),
      el("span", { class: "where" }, l.agents.join(", ")),
      el("span", { class: "num" }, `${l.occurrences.toLocaleString()}×`)),
    el("ul", {}, ...l.files.slice(0, 20).map(f => el("li", {}, el("code", {}, shown(f)))),
      ...(l.files.length > 20 ? [el("li", {}, `and ${plural(l.files.length - 20, "more file")}`)] : [])))));
  $("table").hidden = !n;
  $("next").hidden = !n;
  $("unread").hidden = !r.unread.length;
  $("unread-title").textContent = `${plural(r.unread.length, "file")} not checked`;
  $("unread-list").replaceChildren(...r.unread.slice(0, 20).map(u => el("li", {}, el("code", {}, shown(u.path)), ` ${u.reason}`)));
  view("report");
  $("headline").focus();
}

// Three ways in: the folder picker, files, and drag and drop.
async function* walk(dir, base) {
  for await (const h of dir.values()) {
    const path = `${base}/${h.name}`;
    if (h.kind === "directory") {
      if (!SKIP_DIRS.has(h.name)) yield* walk(h, path);
    } else yield { path, file: await h.getFile() };
  }
}
async function pickFolder() {
  if (!window.showDirectoryPicker) return $("folder-input").click();
  let dir;
  try { dir = await showDirectoryPicker({ id: "logs" }); } catch (e) {
    if (e.name !== "AbortError") $("folder-input").click();
    return;
  }
  const out = [];
  try { for await (const f of walk(dir, dir.name)) out.push(f); } catch (e) {
    return void ($("error").textContent = `The browser could not read that folder: ${e.message}`);
  }
  scan(out);
}
async function fromEntry(entry, base = "") {
  const path = base + entry.name;
  if (entry.isFile) return [{ path, file: await new Promise((ok, no) => entry.file(ok, no)) }];
  if (SKIP_DIRS.has(entry.name)) return [];
  const reader = entry.createReader(), out = [];
  for (;;) { // a reader returns at most 100 entries at a time
    const batch = await new Promise((ok, no) => reader.readEntries(ok, no));
    if (!batch.length) return out;
    for (const e of batch) out.push(...await fromEntry(e, path + "/"));
  }
}
const fromInput = input => {
  scan([...input.files].map(file => ({ path: file.webkitRelativePath || file.name, file })));
  input.value = "";
};

// Fake keys, put together here so that no key-shaped text is in the source.
function sample() {
  const gh = "ghp" + "_" + "A1b2".repeat(9), aws = "AKIA" + "Q7RT4WXZ2MNP5KLD";
  const say = text => JSON.stringify({ type: "tool_result", content: text });
  const at = Date.now();
  const make = (path, lines) => ({ path, file: new File([lines.join("\n") + "\n"], "x", { lastModified: at }) });
  return [
    make(".claude/projects/shop/session-01.jsonl", [say("$ cat .env"), say(`GITHUB_TOKEN=${gh}\nPORT=3000`), say("Server started")]),
    make(".claude/projects/shop/session-02.jsonl", [say(`git clone https://${gh}@github.com/acme/shop`), say(`postgres://shop:${"Tr0ub4dor"}${"Zebra9"}@db.acme.internal:5432/shop`)]),
    make(".codex/sessions/2026/12/session-07.jsonl", [say(`$ printenv\nAWS_ACCESS_KEY_ID=${aws}\nHOME=/home/dev`)]),
  ];
}

$("folder").onclick = pickFolder;
$("files").onclick = () => $("file-input").click();
$("sample").onclick = () => { $("sample-note").hidden = false; scan(sample()); };
$("folder-input").onchange = $("file-input").onchange = e => fromInput(e.target);
$("agent").onchange = showPath;
$("copy").onclick = async () => {
  try { await navigator.clipboard.writeText($("path").textContent); $("copy").textContent = "Copied"; }
  catch { getSelection().selectAllChildren($("path")); $("copy").textContent = "Press Ctrl+C"; }
  setTimeout(() => ($("copy").textContent = "Copy"), 1500);
};
$("cancel").onclick = () => { stop(); view("pick"); };
$("again").onclick = () => { $("sample-note").hidden = true; view("pick"); $("folder").focus(); };
addEventListener("dragover", e => { e.preventDefault(); $("pick").classList.add("over"); });
addEventListener("dragleave", e => { if (!e.relatedTarget) $("pick").classList.remove("over"); });
addEventListener("drop", async e => {
  e.preventDefault();
  $("pick").classList.remove("over");
  if ($("pick").hidden || $("folder").disabled) return;
  const entries = [...e.dataTransfer.items].map(i => i.webkitGetAsEntry()).filter(Boolean);
  try { scan((await Promise.all(entries.map(x => fromEntry(x)))).flat()); }
  catch (err) { $("error").textContent = `The browser could not read that: ${err.message}`; }
});

boot().catch(e => broken(`The scanner did not load (${e.message}). Reload the page, or use the command line version.`));
