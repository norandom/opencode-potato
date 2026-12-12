import { readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { Skill } from "@opencode/plugin";

export const SKILL_IDS = [
  "potato-code-vulnerability-scanning",
  "potato-code-review-changes",
  "potato-code-surface-map",
  "potato-discover-entry-points",
  "potato-review-file",
  "potato-iac-vulnerability-scanning",
  "potato-iac-surface-map",
] as const;

export type PotatoSkillId = (typeof SKILL_IDS)[number];

export interface ParsedSkillMarkdown {
  readonly name: string;
  readonly description?: string;
  readonly autoinvoke?: boolean;
  readonly content: string;
}

export interface LoadSkillsResult {
  readonly skills: readonly Skill.Info[];
  readonly errors: readonly string[];
}

const DEFAULT_SKILLS_DIR = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  "..",
  "assets",
  "skills",
);

function unquoteYamlScalar(raw: string): string {
  const trimmed = raw.trim();
  if (trimmed.length >= 2 && trimmed.startsWith('"') && trimmed.endsWith('"')) {
    try {
      const parsed: unknown = JSON.parse(trimmed);
      if (typeof parsed === "string") {
        return parsed;
      }
    } catch {
      return trimmed.slice(1, -1);
    }
  }
  if (trimmed.length >= 2 && trimmed.startsWith("'") && trimmed.endsWith("'")) {
    return trimmed.slice(1, -1).replaceAll("''", "'");
  }
  return trimmed;
}

function parseYamlBoolean(raw: string): boolean | undefined {
  const normalized = unquoteYamlScalar(raw).toLowerCase();
  if (normalized === "true") return true;
  if (normalized === "false") return false;
  return undefined;
}

export function parseSkillMarkdown(raw: string, fallbackId: string): ParsedSkillMarkdown {
  const normalized = raw.replaceAll("\r\n", "\n").replaceAll("\r", "\n");
  if (!normalized.startsWith("---\n")) {
    return {
      name: fallbackId,
      content: normalized.trimStart(),
    };
  }

  const lines = normalized.split("\n");
  let closingIndex = -1;
  for (let i = 1; i < lines.length; i += 1) {
    if (lines[i]?.trim() === "---") {
      closingIndex = i;
      break;
    }
  }

  if (closingIndex === -1) {
    return {
      name: fallbackId,
      content: normalized.trimStart(),
    };
  }

  const frontmatterLines = lines.slice(1, closingIndex);
  const body = lines.slice(closingIndex + 1).join("\n").replace(/^\n+/, "");

  let name = fallbackId;
  let description: string | undefined;
  let disableModelInvocation: boolean | undefined;
  let explicitAutoinvoke: boolean | undefined;
  let inMetadataBlock = false;

  for (const line of frontmatterLines) {
    if (!line.trim() || line.trimStart().startsWith("#")) {
      continue;
    }

    const isIndented = /^[ \t]+/.test(line);
    if (!isIndented) {
      inMetadataBlock = false;
    }

    const colonIdx = line.indexOf(":");
    if (colonIdx === -1) {
      continue;
    }

    const key = line.slice(0, colonIdx).trim();
    const rawValue = line.slice(colonIdx + 1).trim();

    if (!isIndented && key === "metadata" && rawValue === "") {
      inMetadataBlock = true;
      continue;
    }

    if (inMetadataBlock && isIndented) {
      if (key === "opencode/autoinvoke") {
        const parsed = parseYamlBoolean(rawValue);
        if (parsed !== undefined) {
          explicitAutoinvoke = parsed;
        }
      }
      continue;
    }

    if (key === "name") {
      const value = unquoteYamlScalar(rawValue);
      if (value.length > 0) {
        name = value;
      }
    } else if (key === "description") {
      const value = unquoteYamlScalar(rawValue);
      if (value.length > 0) {
        description = value;
      }
    } else if (key === "disable-model-invocation") {
      const parsed = parseYamlBoolean(rawValue);
      if (parsed !== undefined) {
        disableModelInvocation = parsed;
      }
    } else if (key === "autoinvoke") {
      const parsed = parseYamlBoolean(rawValue);
      if (parsed !== undefined) {
        explicitAutoinvoke = parsed;
      }
    }
  }

  const autoinvoke =
    explicitAutoinvoke !== undefined
      ? explicitAutoinvoke
      : disableModelInvocation === true
        ? false
        : undefined;

  return {
    name,
    description,
    autoinvoke,
    content: body,
  };
}

export function loadBundledSkills(skillsDir: string = DEFAULT_SKILLS_DIR): LoadSkillsResult {
  const skills: Skill.Info[] = [];
  const errors: string[] = [];

  for (const id of SKILL_IDS) {
    const skillPath = path.resolve(skillsDir, id, "SKILL.md");
    let raw: string;
    try {
      raw = readFileSync(skillPath, "utf8");
    } catch (err) {
      errors.push(
        `Failed to load bundled skill '${id}' at '${skillPath}': ${err instanceof Error ? err.message : String(err)}`,
      );
      continue;
    }

    const parsed = parseSkillMarkdown(raw, id);
    const info: Skill.Info = {
      id: Skill.ID.make(id),
      name: Skill.Name.make(parsed.name),
      ...(parsed.description !== undefined ? { description: parsed.description } : {}),
      ...(parsed.autoinvoke !== undefined ? { autoinvoke: parsed.autoinvoke } : {}),
      path: Skill.Info.fields.path.make(skillPath),
      content: parsed.content,
    };
    skills.push(info);
  }

  return { skills, errors };
}
