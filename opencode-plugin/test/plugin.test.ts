import assert from "node:assert/strict";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";

import type { Mcp, Plugin, Skill } from "@opencode/plugin";
import { Host } from "@opencode/plugin/host";

import defaultPlugin, {
  POTATO_KNOWLEDGE_REFERENCE_NAME,
  POTATO_PLUGIN_ID,
  createPotatoPlugin,
  type PluginLogger,
} from "../src/index.ts";
import { SKILL_IDS } from "../src/skills.ts";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PLUGIN_ROOT = path.resolve(__dirname, "..");

interface MockHarness {
  readonly ctx: Plugin.Context;
  readonly mcpServers: Map<string, Mcp.ServerConfig>;
  readonly skills: Map<string, Skill.Info>;
  readonly references: Map<string, { type: "local"; path: string } | { type: "git"; repository: string; branch?: string }>;
  readonly disposedCount: () => number;
  readonly logs: { readonly warnings: string[]; readonly errors: string[] };
  readonly logger: PluginLogger;
}

function createMockHarness(
  options: Record<string, unknown> = {},
  locationDirectory = "/tmp/workspace",
): MockHarness {
  const mcpServers = new Map<string, Mcp.ServerConfig>();
  const skills = new Map<string, Skill.Info>();
  const references = new Map<
    string,
    { type: "local"; path: string } | { type: "git"; repository: string; branch?: string }
  >();
  let disposed = 0;

  const logs = { warnings: [] as string[], errors: [] as string[] };
  const logger: PluginLogger = {
    warn: (message: string) => logs.warnings.push(message),
    error: (message: string) => logs.errors.push(message),
  };

  const makeRegistration = () => ({
    dispose: async () => {
      disposed += 1;
    },
  });

  const ctx = {
    location: {
      directory: locationDirectory,
    },
    options,
    mcp: {
      transform: async (cb: (editor: Parameters<Parameters<Plugin.Context["mcp"]["transform"]>[0]>[0]) => void) => {
        cb({
          list: () => [...mcpServers.entries()] as never,
          get: (name: string) => mcpServers.get(name) as never,
          set: (name: string, config: Mcp.ServerConfig) => {
            mcpServers.set(name, config);
          },
          update: (name: string, update: (config: never) => void) => {
            const current = mcpServers.get(name);
            if (current) update(current as never);
          },
          remove: (name: string) => {
            mcpServers.delete(name);
          },
        });
        return makeRegistration();
      },
    },
    skill: {
      transform: async (
        cb: (editor: Parameters<Parameters<Plugin.Context["skill"]["transform"]>[0]>[0]) => void,
      ) => {
        cb({
          list: () => [...skills.values()] as never,
          get: (id: string) => skills.get(id) as never,
          add: (skill: Skill.Info) => {
            skills.set(String(skill.id), skill);
          },
          update: (id: string, update: (skill: never) => void) => {
            const current = skills.get(id);
            if (current) update(current as never);
          },
          remove: (id: string) => {
            skills.delete(id);
          },
        });
        return makeRegistration();
      },
    },
    reference: {
      transform: async (
        cb: (editor: Parameters<Parameters<Plugin.Context["reference"]["transform"]>[0]>[0]) => void,
      ) => {
        cb({
          list: () => [...references.entries()],
          get: (name: string) => references.get(name),
          add: (
            name: string,
            source: { type: "local"; path: string } | { type: "git"; repository: string; branch?: string },
          ) => {
            references.set(name, source);
          },
          remove: (name: string) => {
            references.delete(name);
          },
        });
        return makeRegistration();
      },
    },
  } as unknown as Plugin.Context;

  return {
    ctx,
    mcpServers,
    skills,
    references,
    disposedCount: () => disposed,
    logs,
    logger,
  };
}

function makeFakePluginRoot(opts: {
  platformDir?: string;
  createPotato?: boolean;
  createIac?: boolean;
  executable?: boolean;
  includeKnowledge?: boolean;
}): string {
  const root = mkdtempSync(path.join(tmpdir(), "potato-plugin-integration-"));
  const targetDir = path.join(root, "bin", opts.platformDir ?? "linux-x64");
  mkdirSync(targetDir, { recursive: true });
  const ext = (opts.platformDir ?? "linux-x64").startsWith("win32-") ? ".exe" : "";

  if (opts.createPotato ?? true) {
    const p = path.join(targetDir, `potato-review${ext}`);
    writeFileSync(p, "#!/bin/sh\nexit 0\n", "utf8");
    chmodSync(p, (opts.executable ?? true) ? 0o755 : 0o644);
  }
  if (opts.createIac ?? true) {
    const p = path.join(targetDir, `potato-iac-hardening${ext}`);
    writeFileSync(p, "#!/bin/sh\nexit 0\n", "utf8");
    chmodSync(p, (opts.executable ?? true) ? 0o755 : 0o644);
  }

  for (const id of SKILL_IDS) {
    const dir = path.join(root, "assets", "skills", id);
    mkdirSync(dir, { recursive: true });
    writeFileSync(
      path.join(dir, "SKILL.md"),
      `---\nname: ${id}\ndescription: "Test skill ${id}"\n---\n\n# ${id}\nContent.\n`,
      "utf8",
    );
  }

  if (opts.includeKnowledge ?? true) {
    mkdirSync(path.join(root, "assets", "knowledge", "review-method"), { recursive: true });
    mkdirSync(path.join(root, "assets", "knowledge", "severity-scale"), { recursive: true });
    writeFileSync(path.join(root, "assets", "knowledge", "review-method", "KNOWLEDGE.md"), "# Review\n", "utf8");
    writeFileSync(path.join(root, "assets", "knowledge", "severity-scale", "KNOWLEDGE.md"), "# Scale\n", "utf8");
  }

  return root;
}

describe("opencode-potato plugin entry & host resolution (Req 7.1)", () => {
  it("exports Plugin.define with id 'potato' and resolves via @opencode/plugin/host", async () => {
    assert.equal(defaultPlugin.id, POTATO_PLUGIN_ID);
    assert.equal(defaultPlugin.id, "potato");
    assert.equal(typeof defaultPlugin.setup, "function");

    const resolved = Host.resolve({ directory: PLUGIN_ROOT });
    assert.equal(resolved.server, pathToFileURL(path.join(PLUGIN_ROOT, "src", "index.ts")).href);
    assert.equal(Host.packageID({ directory: PLUGIN_ROOT }), "opencode-potato");

    assert.ok(resolved.server);
    const loaded = (await Host.load(resolved.server)) as { default?: Plugin.Plugin };
    assert.equal(loaded.default?.id, "potato");
  });

  it("bundles assets/knowledge with review-method and severity-scale", () => {
    const knowledgeDir = path.join(PLUGIN_ROOT, "assets", "knowledge");
    assert.equal(existsSync(path.join(knowledgeDir, "review-method", "KNOWLEDGE.md")), true);
    assert.equal(existsSync(path.join(knowledgeDir, "severity-scale", "KNOWLEDGE.md")), true);
  });
});

describe("opencode-potato setup(ctx) registration (Req 7.2, 7.3, 7.4, 7.5, 7.6)", () => {
  it("registers both Rust MCP servers, all 7 skills, and local knowledge reference, and disposes cleanly", async () => {
    const root = makeFakePluginRoot({});
    try {
      const harness = createMockHarness();
      const plugin = createPotatoPlugin({
        pluginRoot: root,
        platform: "linux",
        arch: "x64",
        logger: harness.logger,
      });

      const cleanup = await plugin.setup(harness.ctx);
      assert.equal(typeof cleanup, "function");
      assert.deepEqual(harness.logs.errors, []);
      assert.deepEqual(harness.logs.warnings, []);

      // MCP servers
      assert.deepEqual([...harness.mcpServers.keys()].sort(), ["potato-iac-hardening", "potato-review"]);
      const potatoCfg = harness.mcpServers.get("potato-review");
      const iacCfg = harness.mcpServers.get("potato-iac-hardening");
      assert.ok(potatoCfg && potatoCfg.type === "local");
      assert.ok(iacCfg && iacCfg.type === "local");
      assert.deepEqual(potatoCfg.command, [path.join(root, "bin", "linux-x64", "potato-review")]);
      assert.deepEqual(iacCfg.command, [path.join(root, "bin", "linux-x64", "potato-iac-hardening")]);
      assert.equal(potatoCfg.protocol, "legacy");
      assert.equal(iacCfg.protocol, "legacy");
      assert.equal(potatoCfg.environment, undefined);

      // Skills
      assert.deepEqual([...harness.skills.keys()], [...SKILL_IDS]);

      // Knowledge reference
      const ref = harness.references.get(POTATO_KNOWLEDGE_REFERENCE_NAME);
      assert.deepEqual(ref, {
        type: "local",
        path: path.join(root, "assets", "knowledge"),
      });

      // Cleanup disposes all 3 registrations (mcp, skill, reference)
      if (cleanup) await cleanup();
      assert.equal(harness.disposedCount(), 3);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  it("skips broken/missing binaries with diagnostic error without blocking valid registrations (Req 7.5)", async () => {
    const root = makeFakePluginRoot({ createPotato: false, createIac: true });
    try {
      const harness = createMockHarness();
      const plugin = createPotatoPlugin({
        pluginRoot: root,
        platform: "linux",
        arch: "x64",
        logger: harness.logger,
      });

      await plugin.setup(harness.ctx);

      assert.equal(harness.mcpServers.has("potato-review"), false);
      assert.equal(harness.mcpServers.has("potato-iac-hardening"), true);
      assert.equal(harness.logs.errors.length, 1);
      assert.match(harness.logs.errors[0] ?? "", /potato-review/);
      assert.equal(harness.skills.size, 7);
      assert.equal(harness.references.has(POTATO_KNOWLEDGE_REFERENCE_NAME), true);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  it("registers readable Windows executables without POSIX execute bits", async () => {
    const root = makeFakePluginRoot({ platformDir: "win32-x64", executable: false });
    try {
      const harness = createMockHarness();
      const plugin = createPotatoPlugin({
        pluginRoot: root,
        platform: "win32",
        arch: "x64",
        logger: harness.logger,
      });

      await plugin.setup(harness.ctx);

      assert.equal(harness.mcpServers.size, 2);
      assert.deepEqual(harness.logs.errors, []);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  it("does not register any broken MCP entry when binaries are non-executable (Req 7.5)", { skip: process.platform === "win32" && "Windows has no POSIX execute bit" }, async () => {
    const root = makeFakePluginRoot({ executable: false });
    try {
      const harness = createMockHarness();
      const plugin = createPotatoPlugin({
        pluginRoot: root,
        platform: "linux",
        arch: "x64",
        logger: harness.logger,
      });

      await plugin.setup(harness.ctx);

      assert.equal(harness.mcpServers.size, 0);
      assert.equal(harness.logs.errors.length, 2);
      assert.match(harness.logs.errors[0] ?? "", /not executable/i);
      assert.equal(harness.skills.size, 7);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  it("applies ctx.options: disabledServers, custom binary override, and POTATO_RG pass-through (Req 7.6)", async () => {
    const root = makeFakePluginRoot({});
    try {
      const customBin = path.join(root, "custom", "potato-bin");
      mkdirSync(path.dirname(customBin), { recursive: true });
      writeFileSync(customBin, "#!/bin/sh\nexit 0\n", "utf8");
      chmodSync(customBin, 0o755);

      const harness = createMockHarness(
        {
          disabledServers: ["potato-iac-hardening"],
          binaries: { "potato-review": "./custom/potato-bin" },
          potatoRg: "/usr/bin/rg",
        },
        root,
      );

      const plugin = createPotatoPlugin({
        pluginRoot: root,
        platform: "linux",
        arch: "x64",
        logger: harness.logger,
      });

      await plugin.setup(harness.ctx);

      assert.deepEqual(harness.logs.errors, []);
      assert.deepEqual(harness.logs.warnings, []);
      assert.equal(harness.mcpServers.has("potato-iac-hardening"), false);

      const potatoCfg = harness.mcpServers.get("potato-review");
      assert.ok(potatoCfg && potatoCfg.type === "local");
      assert.deepEqual(potatoCfg.command, [customBin]);
      assert.deepEqual(potatoCfg.environment, { POTATO_RG: "/usr/bin/rg" });
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  it("logs a diagnostic error and skips knowledge reference if assets/knowledge is missing", async () => {
    const root = makeFakePluginRoot({ includeKnowledge: false });
    try {
      const harness = createMockHarness();
      const plugin = createPotatoPlugin({
        pluginRoot: root,
        platform: "linux",
        arch: "x64",
        logger: harness.logger,
      });

      await plugin.setup(harness.ctx);

      assert.equal(harness.references.size, 0);
      assert.equal(harness.logs.errors.length, 1);
      assert.match(harness.logs.errors[0] ?? "", /knowledge/i);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });
});
