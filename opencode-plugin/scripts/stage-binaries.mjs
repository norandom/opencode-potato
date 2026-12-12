#!/usr/bin/env node
import { chmodSync, copyFileSync, existsSync, mkdirSync } from "node:fs";
import path from "node:path";
import process from "node:process";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const pluginRoot = path.resolve(__dirname, "..");
const repoRoot = path.resolve(pluginRoot, "..");
const releaseDir = process.argv[2]
  ? path.resolve(process.argv[2])
  : path.join(repoRoot, "rust", "target", "release");

const target = `${process.platform}-${process.arch}`;
const supported = new Set([
  "linux-x64",
  "linux-arm64",
  "darwin-arm64",
  "darwin-x64",
  "win32-x64",
]);

if (!supported.has(target)) {
  console.error(`Unsupported host target '${target}'.`);
  process.exit(1);
}

const ext = process.platform === "win32" ? ".exe" : "";
const destDir = path.join(pluginRoot, "bin", target);
mkdirSync(destDir, { recursive: true });

for (const name of ["potato-review", "potato-iac-hardening"]) {
  const src = path.join(releaseDir, `${name}${ext}`);
  const dst = path.join(destDir, `${name}${ext}`);
  if (!existsSync(src)) {
    console.error(`Missing release binary: ${src}`);
    console.error("Build it first with: cargo build --release --workspace (in rust/)");
    process.exit(1);
  }
  copyFileSync(src, dst);
  if (process.platform !== "win32") {
    chmodSync(dst, 0o755);
  }
  console.log(`Staged ${dst}`);
}
