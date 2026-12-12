import { accessSync, constants, statSync } from "node:fs";
import { homedir } from "node:os";
import path from "node:path";
import process from "node:process";
import { fileURLToPath } from "node:url";

import { SERVER_NAMES, type ParsedPluginOptions, type ServerName } from "./options.ts";

export { SERVER_NAMES, type ServerName } from "./options.ts";

export const SUPPORTED_TARGETS = [
  "linux-x64",
  "linux-arm64",
  "darwin-arm64",
  "darwin-x64",
  "win32-x64",
] as const;

export type PlatformTarget = (typeof SUPPORTED_TARGETS)[number];

export type BinarySource = "override" | "binaryDir" | "bundled";

export type BinaryResolution =
  | { readonly status: "disabled"; readonly server: ServerName }
  | {
      readonly status: "resolved";
      readonly server: ServerName;
      readonly binaryPath: string;
      readonly source: BinarySource;
    }
  | {
      readonly status: "missing";
      readonly server: ServerName;
      readonly candidatePath?: string;
      readonly reason: string;
    };

export interface ResolveBinaryContext {
  readonly pluginRoot?: string;
  readonly locationDirectory?: string;
  readonly homeDir?: string;
  readonly platform?: NodeJS.Platform;
  readonly arch?: string;
  readonly options: ParsedPluginOptions;
}

const DEFAULT_PLUGIN_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

export function getPlatformTarget(platform: NodeJS.Platform, arch: string): PlatformTarget | undefined {
  const candidate = `${platform}-${arch}`;
  return (SUPPORTED_TARGETS as readonly string[]).includes(candidate)
    ? (candidate as PlatformTarget)
    : undefined;
}

export function binaryFilename(server: ServerName, platform: NodeJS.Platform): string {
  return platform === "win32" ? `${server}.exe` : server;
}

function validateExecutable(
  candidatePath: string,
  platform: NodeJS.Platform,
): { readonly ok: true } | { readonly ok: false; readonly reason: string } {
  let stats;
  try {
    stats = statSync(candidatePath);
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    if (code === "ENOENT") {
      return { ok: false, reason: `file does not exist at '${candidatePath}'` };
    }
    return {
      ok: false,
      reason: `cannot access '${candidatePath}': ${err instanceof Error ? err.message : String(err)}`,
    };
  }

  if (!stats.isFile()) {
    return { ok: false, reason: `path '${candidatePath}' is not a file` };
  }

  try {
    const mode = platform === "win32" ? constants.R_OK : constants.X_OK;
    accessSync(candidatePath, mode);
  } catch {
    return {
      ok: false,
      reason:
        platform === "win32"
          ? `binary '${candidatePath}' is not readable`
          : `binary '${candidatePath}' is not executable (check file permissions with chmod +x)`,
    };
  }

  return { ok: true };
}

function resolveUserPath(rawPath: string, baseDir: string, homeDir: string): string {
  if (rawPath === "~") {
    return homeDir;
  }
  if (rawPath.startsWith("~/") || rawPath.startsWith("~\\")) {
    return path.join(homeDir, rawPath.slice(2));
  }
  return path.isAbsolute(rawPath) ? path.normalize(rawPath) : path.resolve(baseDir, rawPath);
}

export function resolveServerBinary(server: ServerName, ctx: ResolveBinaryContext): BinaryResolution {
  if (ctx.options.disabledServers.has(server)) {
    return { status: "disabled", server };
  }

  const pluginRoot = ctx.pluginRoot ?? DEFAULT_PLUGIN_ROOT;
  const optionBaseDir = ctx.locationDirectory ?? pluginRoot;
  const homeDir = ctx.homeDir ?? homedir();
  const platform = ctx.platform ?? process.platform;
  const arch = ctx.arch ?? process.arch;
  const exeName = binaryFilename(server, platform);

  const explicitOverride = ctx.options.binaries[server];
  if (explicitOverride !== undefined) {
    const candidatePath = resolveUserPath(explicitOverride, optionBaseDir, homeDir);
    const check = validateExecutable(candidatePath, platform);
    if (!check.ok) {
      return {
        status: "missing",
        server,
        candidatePath,
        reason: `Configured binary override for '${server}' is unusable: ${check.reason}.`,
      };
    }
    return {
      status: "resolved",
      server,
      binaryPath: candidatePath,
      source: "override",
    };
  }

  if (ctx.options.binaryDir !== undefined) {
    const resolvedDir = resolveUserPath(ctx.options.binaryDir, optionBaseDir, homeDir);
    const candidatePath = path.join(resolvedDir, exeName);
    const check = validateExecutable(candidatePath, platform);
    if (!check.ok) {
      return {
        status: "missing",
        server,
        candidatePath,
        reason: `Binary '${server}' in configured binaryDir '${resolvedDir}' is unusable: ${check.reason}.`,
      };
    }
    return {
      status: "resolved",
      server,
      binaryPath: candidatePath,
      source: "binaryDir",
    };
  }

  const target = getPlatformTarget(platform, arch);
  if (!target) {
    return {
      status: "missing",
      server,
      reason: `Unsupported platform '${platform}-${arch}' for bundled '${server}' binary (supported: ${SUPPORTED_TARGETS.join(", ")}). Configure options.binaries["${server}"] or options.binaryDir to supply a custom binary.`,
    };
  }

  const candidatePath = path.join(pluginRoot, "bin", target, exeName);
  const check = validateExecutable(candidatePath, platform);
  if (!check.ok) {
    return {
      status: "missing",
      server,
      candidatePath,
      reason: `Bundled '${server}' binary for target '${target}' is unavailable: ${check.reason}.`,
    };
  }

  return {
    status: "resolved",
    server,
    binaryPath: candidatePath,
    source: "bundled",
  };
}

export function resolveAllServerBinaries(ctx: ResolveBinaryContext): readonly BinaryResolution[] {
  return SERVER_NAMES.map((server) => resolveServerBinary(server, ctx));
}
