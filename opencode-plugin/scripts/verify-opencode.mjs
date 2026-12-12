#!/usr/bin/env node
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import net from "node:net";
import { tmpdir } from "node:os";
import path from "node:path";
import process from "node:process";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PLUGIN_ROOT = path.resolve(__dirname, "..");

const EXPECTED_SKILLS = [
  "potato-code-vulnerability-scanning",
  "potato-code-review-changes",
  "potato-code-surface-map",
  "potato-discover-entry-points",
  "potato-review-file",
  "potato-iac-vulnerability-scanning",
  "potato-iac-surface-map",
];

async function findFreePort() {
  return new Promise((resolve, reject) => {
    const server = net.createServer();
    server.listen(0, "127.0.0.1", () => {
      const address = server.address();
      if (!address || typeof address === "string") {
        server.close(() => reject(new Error("Could not acquire ephemeral port")));
        return;
      }
      server.close(() => resolve(address.port));
    });
    server.on("error", reject);
  });
}

async function sleep(ms) {
  await new Promise((resolve) => setTimeout(resolve, ms));
}

async function fetchJson(url, headers) {
  const response = await fetch(url, { headers });
  if (!response.ok) {
    throw new Error(`HTTP ${response.status} for ${url}`);
  }
  return response.json();
}

async function verifyLocation(baseUrl, headers, label, dir, expectedMcpServers) {
  const query = `?location[directory]=${encodeURIComponent(dir)}`;

  // Wait for plugin activation and MCP connections (up to 15s)
  let potatoPlugin;
  let mcpData = [];
  for (let attempt = 0; attempt < 60; attempt += 1) {
    const pluginsResp = await fetchJson(`${baseUrl}/api/plugin${query}`, headers);
    assert.equal(
      pluginsResp.location?.directory,
      dir,
      `[${label}] server resolved wrong location: ${pluginsResp.location?.directory}`,
    );
    potatoPlugin = pluginsResp.data.find((entry) => entry.id === "potato");

    const mcpResp = await fetchJson(`${baseUrl}/api/mcp${query}`, headers);
    assert.equal(
      mcpResp.location?.directory,
      dir,
      `[${label}] server resolved wrong MCP location: ${mcpResp.location?.directory}`,
    );
    mcpData = mcpResp.data;

    const allConnected = expectedMcpServers.every((name) => {
      const found = mcpData.find((server) => server.name === name);
      return found?.status?.status === "connected";
    });
    const anyFailed = expectedMcpServers.some((name) => {
      const found = mcpData.find((server) => server.name === name);
      return found?.status?.status === "failed";
    });

    if (potatoPlugin?.state?.status === "active" && (allConnected || anyFailed)) {
      break;
    }
    await sleep(250);
  }

  assert.ok(potatoPlugin, `[${label}] expected plugin 'potato' to be registered`);
  assert.equal(
    potatoPlugin.state?.status,
    "active",
    `[${label}] expected plugin 'potato' active, got ${JSON.stringify(potatoPlugin.state)}`,
  );

  for (const name of expectedMcpServers) {
    const found = mcpData.find((server) => server.name === name);
    assert.ok(found, `[${label}] expected MCP server '${name}' to be registered`);
    assert.equal(
      found.status?.status,
      "connected",
      `[${label}] expected MCP server '${name}' connected, got ${JSON.stringify(found.status)}`,
    );
  }

  for (const name of ["potato-review", "potato-iac-hardening"]) {
    if (!expectedMcpServers.includes(name)) {
      const found = mcpData.find((server) => server.name === name);
      assert.equal(found, undefined, `[${label}] expected disabled MCP server '${name}' not to be registered`);
    }
  }

  const skillsResp = await fetchJson(`${baseUrl}/api/skill${query}`, headers);
  const registeredSkillIds = new Set(skillsResp.data.map((skill) => skill.id));
  for (const skillId of EXPECTED_SKILLS) {
    assert.ok(registeredSkillIds.has(skillId), `[${label}] missing registered skill '${skillId}'`);
  }

  const refsResp = await fetchJson(`${baseUrl}/api/reference${query}`, headers);
  const knowledgeRef = refsResp.data.find((ref) => ref.name === "potato-knowledge");
  assert.ok(knowledgeRef, `[${label}] missing registered local reference 'potato-knowledge'`);
  assert.equal(knowledgeRef.source?.type, "local");
  assert.equal(knowledgeRef.source?.path, path.join(PLUGIN_ROOT, "assets", "knowledge"));

  console.log(
    `PASS [${label}]: plugin=potato(active), mcp=[${expectedMcpServers.join(", ")}](connected), skills=7/7, reference=potato-knowledge`,
  );
}

async function main() {
  const scratchRoot =
    process.env.OPENCODE_VERIFY_TMPDIR ||
    (process.platform === "linux" ? "/tmp/opencode" : path.join(tmpdir(), "opencode"));
  mkdirSync(scratchRoot, { recursive: true });
  const base = mkdtempSync(path.join(scratchRoot, "potato-e2e-"));
  const port = await findFreePort();

  const xdgConfig = path.join(base, "xdg-config");
  const xdgData = path.join(base, "xdg-data");
  const xdgCache = path.join(base, "xdg-cache");
  const projJsonc = path.join(base, "proj-jsonc");
  const projOptions = path.join(base, "proj-options");
  const projBroken = path.join(base, "proj-broken");
  const projLocal = path.join(base, "proj-local");

  for (const dir of [
    xdgConfig,
    xdgData,
    xdgCache,
    projJsonc,
    projOptions,
    projBroken,
    path.join(projLocal, ".opencode", "plugins"),
  ]) {
    mkdirSync(dir, { recursive: true });
  }

  writeFileSync(
    path.join(projJsonc, "opencode.jsonc"),
    JSON.stringify(
      {
        $schema: "https://opencode.ai/config.json",
        plugins: [
          {
            package: PLUGIN_ROOT,
            options: { potatoRg: "none" },
          },
        ],
      },
      null,
      2,
    ),
    "utf8",
  );

  writeFileSync(
    path.join(projOptions, "opencode.jsonc"),
    JSON.stringify(
      {
        $schema: "https://opencode.ai/config.json",
        plugins: [
          {
            package: PLUGIN_ROOT,
            options: {
              disabledServers: ["potato-iac-hardening"],
              potatoRg: "none",
            },
          },
        ],
      },
      null,
      2,
    ),
    "utf8",
  );

  writeFileSync(
    path.join(projBroken, "opencode.jsonc"),
    JSON.stringify(
      {
        $schema: "https://opencode.ai/config.json",
        plugins: [
          {
            package: PLUGIN_ROOT,
            options: {
              binaries: {
                "potato-iac-hardening": path.join(base, "does-not-exist-iac"),
              },
            },
          },
        ],
      },
      null,
      2,
    ),
    "utf8",
  );

  symlinkSync(PLUGIN_ROOT, path.join(projLocal, ".opencode", "plugins", "opencode-potato"), "dir");

  const proc = spawn("opencode", ["serve", "--hostname", "127.0.0.1", "--port", String(port)], {
    cwd: base,
    env: {
      ...process.env,
      XDG_CONFIG_HOME: xdgConfig,
      XDG_DATA_HOME: xdgData,
      XDG_CACHE_HOME: xdgCache,
      HOME: base,
    },
    stdio: ["ignore", "pipe", "pipe"],
  });

  let stdout = "";
  let stderr = "";
  let password = "";

  proc.stdout.on("data", (chunk) => {
    stdout += chunk.toString();
    const match = stdout.match(/server password (\S+)/);
    if (match?.[1]) {
      password = match[1];
    }
  });
  proc.stderr.on("data", (chunk) => {
    stderr += chunk.toString();
  });

  const baseUrl = `http://127.0.0.1:${port}`;
  try {
    let headers = {};
    let ready = false;
    for (let attempt = 0; attempt < 60; attempt += 1) {
      if (password) {
        const basic = `Basic ${Buffer.from(`opencode:${password}`).toString("base64")}`;
        try {
          const r = await fetch(`${baseUrl}/api/info`, { headers: { Authorization: basic } });
          if (r.ok) {
            headers = { Authorization: basic };
            ready = true;
            break;
          }
        } catch {
          // wait for server readiness
        }
      }
      await sleep(250);
    }

    if (!ready) {
      throw new Error(`OpenCode test server did not become ready. stderr=${stderr}`);
    }

    await verifyLocation(baseUrl, headers, "opencode.jsonc", projJsonc, ["potato-review", "potato-iac-hardening"]);
    await verifyLocation(baseUrl, headers, "opencode.jsonc (disabledServers)", projOptions, ["potato-review"]);
    await verifyLocation(baseUrl, headers, "opencode.jsonc (missing binary skipped)", projBroken, ["potato-review"]);
    await verifyLocation(baseUrl, headers, ".opencode/plugins/", projLocal, ["potato-review", "potato-iac-hardening"]);
  } finally {
    proc.kill("SIGTERM");
    await sleep(300);
    rmSync(base, { recursive: true, force: true });
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
