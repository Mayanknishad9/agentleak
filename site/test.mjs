// Runs the real worker and scanner in Node with files in memory.
// Build first (see CONTRIBUTING.md), then: node site/test.mjs
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import vm from "node:vm";

const here = name => new URL(name, import.meta.url);
const inbox = [];
let wake;
globalThis.postMessage = m => { inbox.push(m); wake?.(); };
globalThis.FileReaderSync = class {
  readAsArrayBuffer(part) {
    if (part.broken) throw new Error("gone");
    return new Uint8Array(part.bytes).buffer;
  }
};
const file = (data, broken) => {
  const bytes = Buffer.from(data);
  return { size: bytes.length, lastModified: 1.7e12, slice: (a, b) => ({ bytes: bytes.subarray(a, b), broken }) };
};
async function next(type) {
  for (;;) {
    const i = inbox.findIndex(m => m.type === type);
    if (i >= 0) return inbox.splice(i, 1)[0];
    await new Promise(ok => (wake = ok));
  }
}
const timeout = setTimeout(() => { console.error("timed out"); process.exit(1); }, 60_000);

for (const f of ["wasm_exec.js", "worker.js"]) vm.runInThisContext(readFileSync(here(f), "utf8"), f);
globalThis.onmessage({ data: { module: await WebAssembly.compile(readFileSync(here("agentleak.wasm"))) } });
const { info } = await next("ready");
assert.ok(info.rules > 20 && info.agents.some(a => a.name === "Claude Code"));

const token = "ghp" + "_" + "A1b2".repeat(9);
const line = `{"content":"GITHUB_TOKEN=${token}"}\n`;
const scan = async list => {
  const files = list.map((f, i) => ({ ...f, path: `/${i}/${f.path}` })); // as app.js sends them
  globalThis.onmessage({ data: { files } });
  return (await next("done")).report;
};

let r = await scan([
  { path: ".claude/projects/a.jsonl", file: file(line) },
  { path: ".codex/sessions/big.jsonl", file: file(("x".repeat(99) + "\n").repeat(30_000) + line) }, // past the 1 MB read size
  { path: "utf16.txt", file: file(Buffer.concat([Buffer.from([0xff, 0xfe]), Buffer.from(line, "utf16le")])) },
  { path: "utf16-no-mark.txt", file: file(Buffer.from(line, "utf16le")) },
  { path: ".codex/auth.json", file: file(line) },
  { path: ".gemini/oauth_creds.json", file: file(line) },
  { path: "state.vscdb", file: file("SQLite format 3\0" + line) },
  { path: "gone.log", file: file(line, true) },
]);
assert.equal(r.leaks.length, 1);
assert.equal(r.leaks[0].rule, "github-token");
assert.equal(r.leaks[0].occurrences, 4);
assert.deepEqual(r.leaks[0].agents, ["Claude Code", "Codex", "Your files"]);
assert.ok(!JSON.stringify(r).includes(token), "the report must not hold the secret");
assert.equal(r.scanned, 4);
assert.equal(r.logins, 2, "an agent's own login is never read");
assert.deepEqual(r.unread.map(u => u.path), ["/6/state.vscdb", "/7/gone.log"], "a file that was not checked must be listed");

r = await scan([{ path: "clean.txt", file: file("nothing here\n") }]);
assert.deepEqual([r.leaks.length, r.scanned, r.unread.length], [0, 1, 0], "a second scan starts empty");

const mb = file(('{"type":"assistant","message":{"content":[{"type":"text","text":"' + "Reading the file and running the tests again. ".repeat(20) + '"}]}}\n').repeat(20_000));
const t = performance.now();
await scan([{ path: "speed.jsonl", file: mb }]);
console.log(`ok, ${(mb.size / 1e6 / ((performance.now() - t) / 1000)).toFixed(0)} MB/s on plain log text`);
clearTimeout(timeout);
process.exit(0);
