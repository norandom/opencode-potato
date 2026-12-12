import assert from "node:assert/strict";
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";

import {
  SERVER_NAMES,
  binaryFilename,
  getPlatformTarget,
  resolveAllServerBinaries,
  resolveServerBinary,
} from "../src/binaries.ts";
import { parsePluginOptions } from "../src/options.ts";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PLUGIN_ROOT = path.resolve(__dirname, "..");

function makeTempDir(prefix: string): string {
  return mkdtempSync(path.join(tmpdir(), prefix));
}

function createFakeBinary(filePath: string, executable = true): void {
  mkdirSync(path.dirname(filePath), { recursive: true });
  writeFileSync(filePath, "#!/bin/sh\nexit 0\n", "utf8");
  chmodSync(filePath, executable ? 0o755 : 0o644);
}

describe("package.json manifest (Req 7.1)", () => {
  it("declares valid OpenCode V2 plugin metadata and exports", () => {
    const manifest = JSON.parse(
      readFileSync(path.join(PLUGIN_ROOT, "package.json"), "utf8"),
    ) as Record<string, unknown>;

    assert.equal(manifest.name, "opencode-potato");
    assert.equal(manifest.type, "module");
    assert.deepEqual(manifest.exports, { ".": "./src/index.ts" });

    const deps = manifest.dependencies as Record<string, string> | undefined;
    assert.ok(deps && typeof deps["@opencode/plugin"] === "string", "@opencode/plugin dependency required");
  });
});

describe("platform target and binary filename mapping (Req 7.2)", () => {
  it("maps all 5 supported OS/arch combinations", () => {
    assert.equal(getPlatformTarget("linux", "x64"), "linux-x64");
    assert.equal(getPlatformTarget("linux", "arm64"), "linux-arm64");
    assert.equal(getPlatformTarget("darwin", "arm64"), "darwin-arm64");
    assert.equal(getPlatformTarget("darwin", "x64"), "darwin-x64");
    assert.equal(getPlatformTarget("win32", "x64"), "win32-x64");
  });

  it("returns undefined for unsupported OS/arch combinations", () => {
    assert.equal(getPlatformTarget("freebsd", "x64"), undefined);
    assert.equal(getPlatformTarget("win32", "arm64"), undefined);
    assert.equal(getPlatformTarget("linux", "ia32"), undefined);
  });

  it("appends .exe only on win32", () => {
    assert.equal(binaryFilename("potato-review", "linux"), "potato-review");
    assert.equal(binaryFilename("potato-iac-hardening", "darwin"), "potato-iac-hardening");
    assert.equal(binaryFilename("potato-review", "win32"), "potato-review.exe");
    assert.equal(binaryFilename("potato-iac-hardening", "win32"), "potato-iac-hardening.exe");
  });
});

describe("parsePluginOptions (Req 7.6)", () => {
  it("preserves existing IaC opt-outs and binary paths across the server rename", () => {
    const parsed = parsePluginOptions({
      disabledServers: ["iac-hardening"],
      binaries: { "iac-hardening": "/custom/old" },
    });
    assert.ok(parsed.disabledServers.has("potato-iac-hardening"));
    assert.equal(parsed.binaries["potato-iac-hardening"], "/custom/old");
    assert.deepEqual(parsed.warnings, []);
  });

  it("defaults safely when options are undefined or empty", () => {
    const parsed = parsePluginOptions(undefined);
    assert.deepEqual([...parsed.disabledServers], []);
    assert.deepEqual(parsed.binaries, {});
    assert.equal(parsed.binaryDir, undefined);
    assert.equal(parsed.potatoRg, undefined);
    assert.deepEqual(parsed.warnings, []);
  });

  it("parses disabledServers, binaries overrides, binaryDir, and potatoRg", () => {
    const parsed = parsePluginOptions({
      disabledServers: ["potato-iac-hardening"],
      binaries: {
        "potato-review": "/opt/bin/potato-review",
      },
      binaryDir: "/opt/potato",
      potatoRg: "/usr/bin/rg",
    });

    assert.equal(parsed.disabledServers.has("potato-iac-hardening"), true);
    assert.equal(parsed.disabledServers.has("potato-review"), false);
    assert.equal(parsed.binaries["potato-review"], "/opt/bin/potato-review");
    assert.equal(parsed.binaryDir, "/opt/potato");
    assert.equal(parsed.potatoRg, "/usr/bin/rg");
    assert.deepEqual(parsed.warnings, []);
  });

  it("accepts POTATO_RG alias and records warnings for unknown server names without throwing", () => {
    const parsed = parsePluginOptions({
      disabledServers: ["unknown-server", "potato-review", 42],
      binaries: {
        "unknown-server": "/tmp/x",
        "potato-iac-hardening": "",
      },
      POTATO_RG: "none",
    });

    assert.equal(parsed.disabledServers.has("potato-review"), true);
    assert.equal(parsed.disabledServers.size, 1);
    assert.equal(parsed.binaries["potato-iac-hardening"], undefined);
    assert.equal(parsed.potatoRg, "none");
    assert.ok(parsed.warnings.length >= 2, "expected warnings for invalid option entries");
  });

  it("prefers explicit potatoRg over POTATO_RG when both are supplied", () => {
    const parsed = parsePluginOptions({
      potatoRg: "/custom/rg",
      POTATO_RG: "/fallback/rg",
    });
    assert.equal(parsed.potatoRg, "/custom/rg");
  });

  it("supports environment.POTATO_RG and rejects non-object options safely", () => {
    const fromEnv = parsePluginOptions({
      environment: { POTATO_RG: "/usr/local/bin/rg" },
    });
    assert.equal(fromEnv.potatoRg, "/usr/local/bin/rg");
    assert.deepEqual(fromEnv.warnings, []);

    const malformed = parsePluginOptions("bad" as unknown as Record<string, unknown>);
    assert.equal(malformed.disabledServers.size, 0);
    assert.ok(malformed.warnings.length > 0);
  });

  it("emits warnings for malformed field shapes and empty strings without throwing", () => {
    const parsed = parsePluginOptions({
      disabledServers: "potato-review",
      binaries: ["not-an-object"],
      binaryDir: "   ",
      potatoRg: "   ",
    });

    assert.equal(parsed.disabledServers.size, 0);
    assert.deepEqual(parsed.binaries, {});
    assert.equal(parsed.binaryDir, undefined);
    assert.equal(parsed.potatoRg, undefined);
    assert.equal(parsed.warnings.length, 4);
  });
});

describe("binary resolution (Req 7.2, 7.5, 7.6)", () => {
  it("resolves both bundled binaries for the current platform/arch", () => {
    const root = makeTempDir("potato-plugin-test-");
    try {
      const targetDir = path.join(root, "bin", "linux-x64");
      createFakeBinary(path.join(targetDir, "potato-review"), true);
      createFakeBinary(path.join(targetDir, "potato-iac-hardening"), true);

      const results = resolveAllServerBinaries({
        pluginRoot: root,
        platform: "linux",
        arch: "x64",
        options: parsePluginOptions({}),
      });

      assert.equal(results.length, SERVER_NAMES.length);
      for (const result of results) {
        assert.equal(result.status, "resolved");
        if (result.status === "resolved") {
          assert.equal(result.source, "bundled");
          assert.equal(result.binaryPath, path.join(targetDir, result.server));
        }
      }
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  it("resolves win32-x64 .exe binaries without requiring POSIX execute bits", () => {
    const root = makeTempDir("potato-plugin-win32-");
    try {
      const targetDir = path.join(root, "bin", "win32-x64");
      createFakeBinary(path.join(targetDir, "potato-review.exe"), false);
      createFakeBinary(path.join(targetDir, "potato-iac-hardening.exe"), false);

      const res = resolveServerBinary("potato-review", {
        pluginRoot: root,
        platform: "win32",
        arch: "x64",
        options: parsePluginOptions({}),
      });

      assert.equal(res.status, "resolved");
      if (res.status === "resolved") {
        assert.equal(res.binaryPath, path.join(targetDir, "potato-review.exe"));
      }
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  it("reports missing binary cleanly without blocking the other server (Req 7.5)", () => {
    const root = makeTempDir("potato-plugin-missing-");
    try {
      createFakeBinary(path.join(root, "bin", "darwin-arm64", "potato-iac-hardening"), true);

      const results = resolveAllServerBinaries({
        pluginRoot: root,
        platform: "darwin",
        arch: "arm64",
        options: parsePluginOptions({}),
      });

      const potato = results.find((r) => r.server === "potato-review");
      const iac = results.find((r) => r.server === "potato-iac-hardening");

      assert.ok(potato && potato.status === "missing");
      assert.match(potato.reason, /potato-review/);
      assert.match(potato.reason, /darwin-arm64/);
      assert.ok(iac && iac.status === "resolved");
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  it("rejects non-executable binary on POSIX with clear diagnostic (Req 7.5)", { skip: process.platform === "win32" && "Windows has no POSIX execute bit" }, () => {
    const root = makeTempDir("potato-plugin-noexec-");
    try {
      const binPath = path.join(root, "bin", "linux-x64", "potato-review");
      createFakeBinary(binPath, false);

      const res = resolveServerBinary("potato-review", {
        pluginRoot: root,
        platform: "linux",
        arch: "x64",
        options: parsePluginOptions({}),
      });

      assert.equal(res.status, "missing");
      if (res.status === "missing") {
        assert.match(res.reason, /not executable/i);
        assert.match(res.reason, new RegExp(binPath.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")));
      }
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  it("rejects a directory at the binary path with clear diagnostic (Req 7.5)", () => {
    const root = makeTempDir("potato-plugin-dir-");
    try {
      const dirPath = path.join(root, "bin", "linux-x64", "potato-review");
      mkdirSync(dirPath, { recursive: true });

      const res = resolveServerBinary("potato-review", {
        pluginRoot: root,
        platform: "linux",
        arch: "x64",
        options: parsePluginOptions({}),
      });

      assert.equal(res.status, "missing");
      if (res.status === "missing") {
        assert.match(res.reason, /not a file/i);
      }
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  it("honors explicit per-server binaries override and does not fall back if override is broken (Req 7.5, 7.6)", () => {
    const root = makeTempDir("potato-plugin-override-");
    try {
      // Valid bundled binaries exist, plus a custom override binary
      createFakeBinary(path.join(root, "bin", "linux-x64", "potato-review"), true);
      createFakeBinary(path.join(root, "bin", "linux-x64", "potato-iac-hardening"), true);

      const customDir = path.join(root, "custom");
      const customPotato = path.join(customDir, "my-potato");
      createFakeBinary(customPotato, true);

      const validRes = resolveServerBinary("potato-review", {
        pluginRoot: root,
        locationDirectory: customDir,
        platform: "linux",
        arch: "x64",
        options: parsePluginOptions({
          binaries: { "potato-review": "./my-potato" },
        }),
      });
      assert.equal(validRes.status, "resolved");
      if (validRes.status === "resolved") {
        assert.equal(validRes.source, "override");
        assert.equal(validRes.binaryPath, customPotato);
      }

      const brokenRes = resolveServerBinary("potato-iac-hardening", {
        pluginRoot: root,
        platform: "linux",
        arch: "x64",
        options: parsePluginOptions({
          binaries: { "potato-iac-hardening": path.join(customDir, "does-not-exist") },
        }),
      });
      assert.equal(brokenRes.status, "missing");
      if (brokenRes.status === "missing") {
        assert.match(brokenRes.reason, /override/i);
        assert.match(brokenRes.reason, /does-not-exist/);
      }
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  it("supports binaryDir override and disabledServers option (Req 7.6)", () => {
    const root = makeTempDir("potato-plugin-bindir-");
    try {
      const customBinDir = path.join(root, "release");
      createFakeBinary(path.join(customBinDir, "potato-review"), true);
      createFakeBinary(path.join(customBinDir, "potato-iac-hardening"), true);

      const results = resolveAllServerBinaries({
        pluginRoot: root,
        platform: "linux",
        arch: "x64",
        options: parsePluginOptions({
          binaryDir: customBinDir,
          disabledServers: ["potato-iac-hardening"],
        }),
      });

      const potato = results.find((r) => r.server === "potato-review");
      const iac = results.find((r) => r.server === "potato-iac-hardening");

      assert.ok(potato && potato.status === "resolved");
      if (potato.status === "resolved") {
        assert.equal(potato.source, "binaryDir");
        assert.equal(potato.binaryPath, path.join(customBinDir, "potato-review"));
      }
      assert.ok(iac && iac.status === "disabled");
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  it("reports unsupported platform clearly when no override is configured", () => {
    const root = makeTempDir("potato-plugin-unsupported-");
    try {
      const res = resolveServerBinary("potato-review", {
        pluginRoot: root,
        platform: "freebsd",
        arch: "x64",
        options: parsePluginOptions({}),
      });
      assert.equal(res.status, "missing");
      if (res.status === "missing") {
        assert.match(res.reason, /unsupported platform/i);
        assert.match(res.reason, /freebsd-x64/);
      }
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  it("allows explicit overrides even on an unsupported platform and respects disabledServers precedence", () => {
    const root = makeTempDir("potato-plugin-override-unsupported-");
    try {
      const customBin = path.join(root, "custom-potato");
      createFakeBinary(customBin, true);

      const resolved = resolveServerBinary("potato-review", {
        pluginRoot: root,
        platform: "freebsd",
        arch: "x64",
        options: parsePluginOptions({
          binaries: { "potato-review": customBin },
        }),
      });
      assert.equal(resolved.status, "resolved");
      if (resolved.status === "resolved") {
        assert.equal(resolved.binaryPath, customBin);
      }

      const disabled = resolveServerBinary("potato-iac-hardening", {
        pluginRoot: root,
        platform: "freebsd",
        arch: "x64",
        options: parsePluginOptions({
          disabledServers: ["potato-iac-hardening"],
          binaries: { "potato-iac-hardening": "/does/not/exist" },
        }),
      });
      assert.equal(disabled.status, "disabled");
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  it("expands ~/ paths in binaries and binaryDir overrides and does not fall back on broken binaryDir", () => {
    const root = makeTempDir("potato-plugin-home-");
    try {
      const fakeHome = path.join(root, "home");
      const homeBin = path.join(fakeHome, "tools", "potato-review");
      createFakeBinary(homeBin, true);
      // Bundled binary also exists, to verify broken binaryDir does not silently fall back
      createFakeBinary(path.join(root, "bin", "linux-x64", "potato-iac-hardening"), true);

      const resolved = resolveServerBinary("potato-review", {
        pluginRoot: root,
        homeDir: fakeHome,
        platform: "linux",
        arch: "x64",
        options: parsePluginOptions({
          binaries: { "potato-review": "~/tools/potato-review" },
        }),
      });
      assert.equal(resolved.status, "resolved");
      if (resolved.status === "resolved") {
        assert.equal(resolved.binaryPath, homeBin);
      }

      const brokenDirRes = resolveServerBinary("potato-iac-hardening", {
        pluginRoot: root,
        homeDir: fakeHome,
        platform: "linux",
        arch: "x64",
        options: parsePluginOptions({
          binaryDir: "~/missing-dir",
        }),
      });
      assert.equal(brokenDirRes.status, "missing");
      if (brokenDirRes.status === "missing") {
        assert.match(brokenDirRes.reason, /binaryDir/i);
        assert.match(brokenDirRes.reason, /missing-dir/);
      }
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });
});
