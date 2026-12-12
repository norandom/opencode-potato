import { statSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { Mcp, Plugin } from "@opencode/plugin";

import { resolveAllServerBinaries, type ServerName } from "./binaries.ts";
import { parsePluginOptions } from "./options.ts";
import { loadBundledSkills } from "./skills.ts";

export const POTATO_PLUGIN_ID = "potato";
export const POTATO_KNOWLEDGE_REFERENCE_NAME = "potato-knowledge";

export interface PluginLogger {
  readonly warn: (message: string) => void;
  readonly error: (message: string) => void;
}

export interface PotatoPluginOverrides {
  readonly pluginRoot?: string;
  readonly platform?: NodeJS.Platform;
  readonly arch?: string;
  readonly logger?: PluginLogger;
}

interface Disposable {
  dispose(): Promise<void>;
}

const DEFAULT_PLUGIN_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

const DEFAULT_LOGGER: PluginLogger = {
  warn: (message: string) => console.warn(`[opencode-potato] ${message}`),
  error: (message: string) => console.error(`[opencode-potato] ${message}`),
};

function isReadableDirectory(dirPath: string): boolean {
  try {
    return statSync(dirPath).isDirectory();
  } catch {
    return false;
  }
}

export function createPotatoPlugin(overrides: PotatoPluginOverrides = {}): Plugin.Plugin {
  const pluginRoot = overrides.pluginRoot ?? DEFAULT_PLUGIN_ROOT;
  const logger = overrides.logger ?? DEFAULT_LOGGER;

  return Plugin.define({
    id: POTATO_PLUGIN_ID,
    async setup(ctx) {
      const registrations: Disposable[] = [];
      const options = parsePluginOptions(ctx.options);

      for (const warning of options.warnings) {
        logger.warn(warning);
      }

      // 1. Resolve native Rust MCP binaries and register valid local stdio servers
      const resolutions = resolveAllServerBinaries({
        pluginRoot,
        locationDirectory: ctx.location.directory,
        platform: overrides.platform,
        arch: overrides.arch,
        options,
      });

      const resolvedServers: Array<readonly [ServerName, Mcp.LocalConfig]> = [];
      for (const result of resolutions) {
        if (result.status === "disabled") {
          continue;
        }
        if (result.status === "missing") {
          logger.error(`Skipping MCP server '${result.server}': ${result.reason}`);
          continue;
        }

        const environment =
          result.server === "potato-review" && options.potatoRg !== undefined
            ? { POTATO_RG: options.potatoRg }
            : undefined;

        const config = new Mcp.LocalConfig({
          type: "local",
          command: [result.binaryPath],
          protocol: "legacy",
          ...(environment !== undefined ? { environment } : {}),
        });
        resolvedServers.push([result.server, config]);
      }

      if (resolvedServers.length > 0) {
        registrations.push(
          await ctx.mcp.transform((editor) => {
            for (const [name, config] of resolvedServers) {
              editor.set(name, config);
            }
          }),
        );
      }

      // 2. Load and register the 7 bundled security skills
      const skillsDir = path.join(pluginRoot, "assets", "skills");
      const { skills, errors: skillErrors } = loadBundledSkills(skillsDir);
      for (const error of skillErrors) {
        logger.error(error);
      }
      if (skills.length > 0) {
        registrations.push(
          await ctx.skill.transform((editor) => {
            for (const skill of skills) {
              editor.add(skill);
            }
          }),
        );
      }

      // 3. Register bundled knowledge base (review-method, severity-scale) as a local reference
      const knowledgeDir = path.resolve(pluginRoot, "assets", "knowledge");
      if (!isReadableDirectory(knowledgeDir)) {
        logger.error(`Bundled knowledge directory not found at '${knowledgeDir}'; skipping reference registration.`);
      } else {
        registrations.push(
          await ctx.reference.transform((editor) => {
            editor.add(POTATO_KNOWLEDGE_REFERENCE_NAME, {
              type: "local",
              path: knowledgeDir,
            });
          }),
        );
      }

      return async () => {
        await Promise.all(registrations.map((registration) => registration.dispose()));
      };
    },
  });
}

export default createPotatoPlugin();
