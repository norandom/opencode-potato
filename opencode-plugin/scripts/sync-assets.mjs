#!/usr/bin/env node
import { cpSync, existsSync, mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import path from "node:path";
import process from "node:process";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const pluginRoot = path.resolve(__dirname, "..");
const repoRoot = path.resolve(pluginRoot, "..");
const sourceRoot = path.join(repoRoot, "vibe-security", "vibe-security");

const skillsSrc = path.join(sourceRoot, "skills");
const knowledgeSrc = path.join(sourceRoot, "ai.mistral.vibe", "knowledge");

if (!existsSync(skillsSrc) || !existsSync(knowledgeSrc)) {
  console.error(`Expected source assets under '${sourceRoot}'.`);
  process.exit(1);
}

const assetsRoot = path.join(pluginRoot, "assets");
const skillsDst = path.join(assetsRoot, "skills");
const knowledgeDst = path.join(assetsRoot, "knowledge");

rmSync(skillsDst, { recursive: true, force: true });
rmSync(knowledgeDst, { recursive: true, force: true });
mkdirSync(assetsRoot, { recursive: true });

// Translate upstream identifiers once at import time, including cross-skill links.
const skills = readdirSync(skillsSrc, { withFileTypes: true })
  .filter(entry => entry.isDirectory())
  .map(entry => entry.name);
for (const skill of skills) {
  cpSync(path.join(skillsSrc, skill), path.join(skillsDst, "potato-" + skill), { recursive: true });
}
cpSync(knowledgeSrc, knowledgeDst, { recursive: true });

for (const file of readdirSync(assetsRoot, { recursive: true })) {
  if (!file.endsWith(".md")) continue;
  const target = path.join(assetsRoot, file);
  let text = readFileSync(target, "utf8")
    .replaceAll(".sunfire/maps/", ".potato-map/")
    .replaceAll(".sunfire/runs/", ".potato-review/")
    .replaceAll(".sunfire/", file.endsWith("report.md") ? ".potato-map/" : ".potato-review/")
    .replaceAll("Sunfire", "Potato")
    .replaceAll("sunfire", "potato")
    .replaceAll("iac-hardening", "potato-iac-hardening")
    .replaceAll("iac_hardening.", "potato_iac_hardening.")
    .replaceAll("/vibe-security:", "@");
  for (const skill of skills) text = text.replaceAll(skill, "potato-" + skill);
  if (file === path.join("skills", "potato-code-vulnerability-scanning", "SKILL.md")) {
    // The upstream client-specific preflight treats OpenCode as headless.
    const start = text.indexOf("\n# Scan a repository");
    const end = text.indexOf("\n## 2. The quick pass", start);
    if (start < 0 || end < 0) throw new Error("Upstream scope section changed");
    const dialogue = readFileSync(path.join(__dirname, "scope-dialogue.md"), "utf8");
    text = text.slice(0, text.indexOf("\n", start + 1)) + "\n\n" + dialogue + text.slice(end);
  }
  writeFileSync(target, text);
}

console.log(`Synced skills -> ${skillsDst}`);
console.log(`Synced knowledge -> ${knowledgeDst}`);
