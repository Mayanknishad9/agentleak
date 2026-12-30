// Runs the Go scanner off the page's main thread. app.js starts it together
// with Go's wasm_exec.js. The files the user picked are the whole file system:
// "/0/.claude/history.jsonl" is entry 0, and nothing can be written.
const files = new Map(); // path -> File
const open = new Map(); // descriptor -> { file, pos }
let nextFd = 100, readBytes = 0, lastPost = 0;

const fail = (code, msg) => Object.assign(new Error(msg || code), { code });
const stat = f => ({
  dev: 0, ino: 0, mode: 0o100444, nlink: 1, uid: 0, gid: 0, rdev: 0, size: f.size, blksize: 4096, blocks: 0,
  atimeMs: f.lastModified, mtimeMs: f.lastModified, ctimeMs: f.lastModified, isDirectory: () => false,
});
const byPath = (path, cb, use) => (files.has(path) ? cb(null, use(files.get(path))) : cb(fail("ENOENT")));

Object.assign(globalThis.fs, {
  stat: (path, cb) => byPath(path, cb, stat),
  lstat: (path, cb) => byPath(path, cb, stat),
  fstat: (fd, cb) => (open.has(fd) ? cb(null, stat(open.get(fd).file)) : cb(fail("EBADF"))),
  open: (path, flags, mode, cb) => byPath(path, cb, file => (open.set(++nextFd, { file, pos: 0 }), nextFd)),
  close: (fd, cb) => (open.delete(fd), cb(null)),
  read(fd, buf, offset, length, position, cb) {
    const h = open.get(fd);
    if (!h) return cb(fail("EBADF"));
    const at = position ?? h.pos;
    let chunk;
    try {
      chunk = new Uint8Array(new FileReaderSync().readAsArrayBuffer(h.file.slice(at, at + length)));
    } catch (e) {
      return cb(fail("EIO", e.message)); // deleted, locked or changed since it was picked
    }
    buf.set(chunk, offset);
    if (position == null) h.pos += chunk.length;
    readBytes += chunk.length;
    if (Date.now() - lastPost > 100) {
      lastPost = Date.now();
      postMessage({ type: "progress", bytes: readBytes });
    }
    cb(null, chunk.length);
  },
});

globalThis.onmessage = async ({ data }) => {
  if (data.module) {
    const go = new Go();
    go.run(await WebAssembly.instantiate(data.module, go.importObject));
    postMessage({ type: "ready", info: JSON.parse(agentleakInfo()) });
    return;
  }
  files.clear();
  readBytes = 0;
  for (const { path, file } of data.files) files.set(path, file);
  const list = [...files].map(([Path, f]) => ({ Path, Size: f.size }));
  agentleakScan(JSON.stringify(list), out => postMessage({ type: "done", report: JSON.parse(out) }));
};
