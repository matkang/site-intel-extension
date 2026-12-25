#!/usr/bin/env node
// Copies the runtime extension files from src/ into dist/ (clean build).
import { cpSync, rmSync, mkdirSync, readdirSync, statSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const src = join(root, "src");
const dist = join(root, "dist");
const RUNTIME = ["manifest.json", "popup.html", "popup.css", "popup.js", "lib", "icons"];

rmSync(dist, { recursive: true, force: true });
mkdirSync(dist, { recursive: true });
for (const name of RUNTIME) cpSync(join(src, name), join(dist, name), { recursive: true });

function walk(dir, prefix = "") {
  const out = [];
  for (const n of readdirSync(dir).sort()) {
    const p = join(dir, n);
    if (statSync(p).isDirectory()) out.push(...walk(p, prefix + n + "/"));
    else out.push(prefix + n);
  }
  return out;
}
console.log("dist/:\n  " + walk(dist).join("\n  "));
