// Files of one app, kept inside the folder the person chose. Nothing outside it can be read or written.
import { createHash } from "node:crypto";
import { existsSync, lstatSync, mkdirSync, readFileSync, readdirSync, realpathSync, writeFileSync } from "node:fs";
import { dirname, join, relative } from "node:path";

export const MANIFEST = "manifest.template.json";
const APP_RE = /^[a-z0-9][a-z0-9-]{0,40}$/;
const PATH_RE = /^(?:[A-Za-z0-9_-][A-Za-z0-9._-]*\/)*[A-Za-z0-9_-][A-Za-z0-9._-]*$/;
const MAX_FILE = 1024 * 1024, MAX_READ = 200 * 1024, MAX_FILES = 200, MAX_TOTAL = 5 * 1024 * 1024;

export function openRoot(root) {
  const base = realpathSync(root);
  const kind = (p) => lstatSync(p, { throwIfNoEntry: false });
  function appDir(app, mustExist = true) {
    if (typeof app !== "string" || !APP_RE.test(app)) throw new Error("App folder names use lowercase letters, digits and dashes.");
    const dir = join(base, app), st = kind(dir);
    if (st && !st.isDirectory()) throw new Error(`${app} is not a plain folder.`);
    if (!st && mustExist) throw new Error(`There is no app folder called ${app}.`);
    return dir;
  }
  function fileIn(app, path) {
    if (typeof path !== "string" || path.length > 200 || !PATH_RE.test(path) || path.split("/").includes("..")) throw new Error(`Not an allowed file name: ${JSON.stringify(path)}. Use plain names inside the app folder.`);
    let at = appDir(app);
    const parts = path.split("/");
    parts.forEach((p, i) => {
      at = join(at, p);
      const st = kind(at);
      if (st && (st.isSymbolicLink() || (i < parts.length - 1 ? !st.isDirectory() : !st.isFile()))) throw new Error(`${path} is not a plain file. Links aren't followed.`);
    });
    return at;
  }
  function walk(dir) {
    return readdirSync(dir).sort().flatMap((n) => {
      const p = join(dir, n), st = lstatSync(p);
      if (n.startsWith(".") || n === "node_modules") return [];
      if (st.isDirectory()) return walk(p);
      if (st.isFile()) return [p];
      throw new Error(`${relative(base, p)} is a link or special file. Remove it: PWX only packs plain files.`);
    });
  }
  return {
    base,
    apps: () => readdirSync(base).filter((n) => APP_RE.test(n) && kind(join(base, n)).isDirectory()),
    exists: (app) => existsSync(appDir(app, false)),
    list(app) {
      const dir = appDir(app), all = walk(dir);
      if (all.length > MAX_FILES) throw new Error(`Too many files (${all.length}); the limit is ${MAX_FILES}.`);
      return all.map((p) => ({ path: relative(dir, p).split("\\").join("/"), bytes: lstatSync(p).size }));
    },
    read(app, path) {
      const p = fileIn(app, path), st = kind(p);
      if (!st) throw new Error(`There is no ${path} in ${app}.`);
      if (st.size > MAX_READ) throw new Error(`${path} is too big to read here (${st.size} bytes).`);
      const b = readFileSync(p);
      if (b.includes(0)) throw new Error(`${path} isn't a text file.`);
      return b.toString("utf8");
    },
    write(app, path, content) {
      if (Buffer.byteLength(content) > MAX_FILE) throw new Error("That file is over 1 MB.");
      const p = fileIn(app, path);
      mkdirSync(dirname(p), { recursive: true });
      writeFileSync(p, content);
    },
    create(app) { const d = appDir(app, false); if (existsSync(d)) throw new Error(`${app} already exists. Pick another name.`); mkdirSync(d); },
    // Everything that would go into the package, and a fingerprint of exactly that.
    gather(app) {
      const dir = appDir(app), files = {}, hash = createHash("sha256");
      if (!existsSync(join(dir, MANIFEST))) throw new Error(`${app} has no ${MANIFEST}, so it isn't a PWX app yet. Make one with pwx_new and copy the ideas over.`);
      const templateText = readFileSync(fileIn(app, MANIFEST), "utf8");
      hash.update(templateText);
      let total = 0;
      for (const { path, bytes } of this.list(app)) {
        if (path === MANIFEST) continue;
        if ((total += bytes) > MAX_TOTAL) throw new Error("The app is over 5 MB.");
        const b = readFileSync(join(dir, path));
        files["app/" + path] = new Uint8Array(b);
        hash.update(`\0${path}\0${b.length}\0`).update(b);
      }
      return { templateText, files, digest: hash.digest("hex") };
    },
  };
}
