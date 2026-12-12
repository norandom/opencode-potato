#!/usr/bin/env node
import { cpSync, existsSync, mkdirSync, rmSync } from "node:fs";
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

cpSync(skillsSrc, skillsDst, { recursive: true });
cpSync(knowledgeSrc, knowledgeDst, { recursive: true });

console.log(`Synced skills -> ${skillsDst}`);
console.log(`Synced knowledge -> ${knowledgeDst}`);
