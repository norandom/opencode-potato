import assert from "node:assert/strict";
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";

import { SKILL_IDS, loadBundledSkills, parseSkillMarkdown } from "../src/skills.ts";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PLUGIN_ROOT = path.resolve(__dirname, "..");
const BUNDLED_SKILLS_DIR = path.join(PLUGIN_ROOT, "assets", "skills");

describe("parseSkillMarkdown (Req 7.3)", () => {
  it("parses double-quoted frontmatter and strips it from Markdown body", () => {
    const raw = [
      "---",
      "name: potato-code-review-changes",
      'description: "Review \\"diff\\" changes safely."',
      "---",
      "",
      "# Heading",
      "Body text.",
    ].join("\n");

    const parsed = parseSkillMarkdown(raw, "fallback-id");
    assert.equal(parsed.name, "potato-code-review-changes");
    assert.equal(parsed.description, 'Review "diff" changes safely.');
    assert.equal(parsed.autoinvoke, undefined);
    assert.equal(parsed.content, "# Heading\nBody text.");
  });

  it("handles CRLF line endings and single-quoted values", () => {
    const raw = [
      "---",
      "name: 'My ''Skill'''",
      "description: 'Short summary'",
      "---",
      "",
      "# Title",
      "Line two",
    ].join("\r\n");

    const parsed = parseSkillMarkdown(raw, "fallback-id");
    assert.equal(parsed.name, "My 'Skill'");
    assert.equal(parsed.description, "Short summary");
    assert.equal(parsed.content, "# Title\nLine two");
  });

  it("falls back to skill ID when frontmatter is absent", () => {
    const parsed = parseSkillMarkdown("# Plain body\nDetails.", "plain-skill");
    assert.equal(parsed.name, "plain-skill");
    assert.equal(parsed.description, undefined);
    assert.equal(parsed.content, "# Plain body\nDetails.");
  });

  it("respects disable-model-invocation and metadata.opencode/autoinvoke precedence", () => {
    const disabled = parseSkillMarkdown(
      "---\nname: a\ndisable-model-invocation: true\n---\nBody",
      "a",
    );
    assert.equal(disabled.autoinvoke, false);

    const overridden = parseSkillMarkdown(
      "---\nname: b\ndisable-model-invocation: true\nmetadata:\n  opencode/autoinvoke: true\n---\nBody",
      "b",
    );
    assert.equal(overridden.autoinvoke, true);

    const metaDisabled = parseSkillMarkdown(
      "---\nname: c\nmetadata:\n  opencode/autoinvoke: false\n---\nBody",
      "c",
    );
    assert.equal(metaDisabled.autoinvoke, false);
  });
});

describe("loadBundledSkills (Req 7.3)", () => {
  it("loads all 7 bundled security skills with valid metadata, paths, and stripped bodies", () => {
    const { skills, errors } = loadBundledSkills(BUNDLED_SKILLS_DIR);

    assert.deepEqual(errors, []);
    assert.equal(skills.length, 7);
    assert.deepEqual(
      skills.map((s) => String(s.id)),
      [...SKILL_IDS],
    );

    for (const skill of skills) {
      assert.match(String(skill.id), /^potato-/);
      assert.equal(String(skill.name), String(skill.id));
      assert.ok(
        typeof skill.description === "string" && skill.description.length > 20,
        `missing description for ${String(skill.id)}`,
      );
      assert.ok(path.isAbsolute(String(skill.path)), `path must be absolute for ${String(skill.id)}`);
      assert.equal(existsSync(String(skill.path)), true);
      assert.ok(skill.content.length > 100, `content too short for ${String(skill.id)}`);
      assert.equal(skill.content.startsWith("---"), false, `frontmatter should be stripped for ${String(skill.id)}`);
    }

    const scan = skills.find((skill) => skill.id === "potato-code-vulnerability-scanning");
    assert.ok(scan);
    assert.match(scan.content, /ASK FIRST/);
    assert.match(scan.content, /Wait for the user's answer/);
    assert.doesNotMatch(scan.content, /unspecified client/);

    const iacRefsDir = path.join(BUNDLED_SKILLS_DIR, "potato-iac-vulnerability-scanning", "references");
    for (const refFile of [
      "checks-aws.md",
      "checks-gcp.md",
      "checks-k8s.md",
      "exposure-paths.md",
      "inventory.md",
      "report-format.md",
    ]) {
      assert.equal(existsSync(path.join(iacRefsDir, refFile)), true, `missing IaC reference ${refFile}`);
    }
  });

  it("records errors for missing skill files without aborting other skills", () => {
    const tempRoot = mkdtempSync(path.join(tmpdir(), "potato-skills-test-"));
    try {
      const onlyDir = path.join(tempRoot, "potato-review-file");
      mkdirSync(onlyDir, { recursive: true });
      writeFileSync(
        path.join(onlyDir, "SKILL.md"),
        "---\nname: potato-review-file\ndescription: Single skill\n---\n# Review file\n",
        "utf8",
      );

      const { skills, errors } = loadBundledSkills(tempRoot);
      assert.equal(skills.length, 1);
      assert.equal(String(skills[0]?.id), "potato-review-file");
      assert.equal(errors.length, 6);
    } finally {
      rmSync(tempRoot, { recursive: true, force: true });
    }
  });
});
