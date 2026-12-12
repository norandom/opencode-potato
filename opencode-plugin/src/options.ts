import type { PluginOptions } from "@opencode/plugin";

export const SERVER_NAMES = ["potato-review", "potato-iac-hardening"] as const;

export type ServerName = (typeof SERVER_NAMES)[number];

export interface ParsedPluginOptions {
  readonly disabledServers: ReadonlySet<ServerName>;
  readonly binaries: Readonly<Partial<Record<ServerName, string>>>;
  readonly binaryDir?: string;
  readonly potatoRg?: string;
  readonly warnings: readonly string[];
}

export function isServerName(value: unknown): value is ServerName {
  return typeof value === "string" && (SERVER_NAMES as readonly string[]).includes(value);
}

// Keep pre-alpha.3 opt-outs and path overrides effective after an update.
function canonicalServerName(value: unknown): ServerName | undefined {
  if (value === "iac-hardening") return "potato-iac-hardening";
  return isServerName(value) ? value : undefined;
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function parseNonEmptyString(value: unknown): string | undefined {
  if (typeof value !== "string") return undefined;
  const trimmed = value.trim();
  return trimmed.length > 0 ? trimmed : undefined;
}

export function parsePluginOptions(raw: PluginOptions | Record<string, unknown> | undefined): ParsedPluginOptions {
  const disabledServers = new Set<ServerName>();
  const binaries: Partial<Record<ServerName, string>> = {};
  const warnings: string[] = [];

  if (raw === undefined || raw === null) {
    return { disabledServers, binaries, warnings };
  }

  if (!isPlainRecord(raw)) {
    warnings.push("Plugin options must be an object; using defaults.");
    return { disabledServers, binaries, warnings };
  }

  if (raw.disabledServers !== undefined) {
    if (!Array.isArray(raw.disabledServers)) {
      warnings.push("Option 'disabledServers' must be an array of server names; ignoring.");
    } else {
      for (const entry of raw.disabledServers) {
        const server = canonicalServerName(entry);
        if (server) {
          disabledServers.add(server);
        } else {
          warnings.push(
            `Unknown or invalid server in 'disabledServers': ${JSON.stringify(entry)} (expected one of: ${SERVER_NAMES.join(", ")}).`,
          );
        }
      }
    }
  }

  if (raw.binaries !== undefined) {
    if (!isPlainRecord(raw.binaries)) {
      warnings.push("Option 'binaries' must be an object mapping server names to file paths; ignoring.");
    } else {
      for (const [key, value] of Object.entries(raw.binaries)) {
        const server = canonicalServerName(key);
        if (!server) {
          warnings.push(
            `Unknown server key in 'binaries': ${JSON.stringify(key)} (expected one of: ${SERVER_NAMES.join(", ")}).`,
          );
          continue;
        }
        const parsedPath = parseNonEmptyString(value);
        if (!parsedPath) {
          warnings.push(`Invalid binary path override for '${key}': expected a non-empty string; ignoring.`);
          continue;
        }
        if (server === key || binaries[server] === undefined) {
          binaries[server] = parsedPath;
        }
      }
    }
  }

  let binaryDir: string | undefined;
  if (raw.binaryDir !== undefined) {
    const parsedDir = parseNonEmptyString(raw.binaryDir);
    if (!parsedDir) {
      warnings.push("Option 'binaryDir' must be a non-empty string; ignoring.");
    } else {
      binaryDir = parsedDir;
    }
  }

  let potatoRg: string | undefined;
  if (raw.potatoRg !== undefined) {
    const parsedRg = parseNonEmptyString(raw.potatoRg);
    if (!parsedRg) {
      warnings.push("Option 'potatoRg' must be a non-empty string; ignoring.");
    } else {
      potatoRg = parsedRg;
    }
  } else if (raw.POTATO_RG !== undefined) {
    const parsedRg = parseNonEmptyString(raw.POTATO_RG);
    if (!parsedRg) {
      warnings.push("Option 'POTATO_RG' must be a non-empty string; ignoring.");
    } else {
      potatoRg = parsedRg;
    }
  } else if (isPlainRecord(raw.environment) && raw.environment.POTATO_RG !== undefined) {
    const parsedRg = parseNonEmptyString(raw.environment.POTATO_RG);
    if (!parsedRg) {
      warnings.push("Option 'environment.POTATO_RG' must be a non-empty string; ignoring.");
    } else {
      potatoRg = parsedRg;
    }
  }

  return {
    disabledServers,
    binaries,
    binaryDir,
    potatoRg,
    warnings,
  };
}
