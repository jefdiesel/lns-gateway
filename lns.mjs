#!/usr/bin/env node
// Unified zero-npm `lns` CLI entrypoint for `lns publish` (single publish for https:// and lns://).
// Also preserves direct folder-only `lns publish <folder> <name>` usage.
// Zero npm dependencies, Node 24+.

import { realpathSync } from "node:fs";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";

import { DEFAULT_CONFIG } from "./derive.mjs";
import { formatPublishPlan, publishSite } from "./publish.mjs";
import { formatSinglePublishUsage, runSinglePublishCli } from "./single-publish.mjs";

function splitPositionalAndFlags(argv) {
  const positional = [];
  const flags = {};
  const excludes = [];
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "-y") {
      flags.yes = true;
    } else if (arg === "-h") {
      flags.help = true;
    } else if (arg.startsWith("--")) {
      const eq = arg.indexOf("=");
      const key = eq >= 0 ? arg.slice(2, eq) : arg.slice(2);
      const inlineVal = eq >= 0 ? arg.slice(eq + 1) : undefined;
      const next = argv[i + 1];
      if (
        inlineVal === undefined &&
        (key === "dry-run" ||
          key === "lns-only" ||
          key === "https-only" ||
          key === "yes" ||
          key === "strict" ||
          key === "no-avatar" ||
          key === "no-a11y" ||
          key === "no-discover" ||
          key === "discover" ||
          key === "no-diff" ||
          key === "onchain" ||
          key === "json" ||
          key === "help")
      ) {
        flags[key] = true;
      } else if (key === "exclude") {
        if (inlineVal !== undefined) {
          excludes.push(inlineVal);
        } else if (next !== undefined && !next.startsWith("--")) {
          excludes.push(next);
          i += 1;
        }
      } else if (inlineVal !== undefined) {
        flags[key] = inlineVal;
      } else if (next !== undefined && !next.startsWith("--")) {
        flags[key] = next;
        i += 1;
      } else {
        flags[key] = true;
      }
    } else {
      positional.push(arg);
    }
  }
  if (excludes.length > 0) flags.exclude = excludes;
  return { positional, flags };
}

export async function runLnsCli(
  argv = process.argv.slice(2),
  { cwd = process.cwd(), fetchImpl = fetch, log = console.log, errLog = console.error } = {},
) {
  const cmd = argv[0];
  if (!cmd || cmd === "-h" || cmd === "--help" || cmd === "help") {
    log(
      [
        "Usage: lns <command> [options]",
        "",
        "Commands:",
        "  publish [options]                Single publish from lns.json to https:// and lns://",
        "  publish <folder> <name> [opts]   Upload a folder directly to Logos Storage (LNS only)",
        "",
        formatSinglePublishUsage(),
      ].join("\n"),
    );
    return 0;
  }

  if (cmd === "publish") {
    const subArgv = argv.slice(1);
    const { positional, flags } = splitPositionalAndFlags(subArgv);

    // Direct 2-arg legacy mode: `lns publish <folder> <name> [options]`
    if (!flags.help && positional.length >= 2) {
      const [folderPath, rawName] = positional;
      const strFlag = (v) => (typeof v === "string" ? v : undefined);
      const result = await publishSite(folderPath, rawName, {
        storageApi: strFlag(flags.storage) ?? process.env.LOGOS_STORAGE_API ?? DEFAULT_CONFIG.storageApi,
        sequencer:
          strFlag(flags.sequencer) ||
          strFlag(flags.rpc) ||
          process.env.LNS_SEQUENCER_URL ||
          DEFAULT_CONFIG.sequencer,
        registry: strFlag(flags.registry) || process.env.LNS_REGISTRY || DEFAULT_CONFIG.registry,
        fetchImpl,
        prevRootCid: strFlag(flags["prev-root"]) || null,
        noDiff: Boolean(flags["no-diff"]),
        dryRun: Boolean(flags["dry-run"]),
        onChain: Boolean(flags.onchain),
        title: strFlag(flags.title) || null,
        rootOutFile: strFlag(flags["root-out"]) || null,
        exclude: Array.isArray(flags.exclude) ? flags.exclude : [],
      });
      if (flags.json) {
        log(JSON.stringify(result, null, 2));
      } else {
        log(formatPublishPlan(result));
      }
      return 0;
    }

    return runSinglePublishCli(subArgv, { cwd, fetchImpl, log, errLog });
  }

  errLog(`Unknown command: ${cmd}`);
  errLog(formatSinglePublishUsage());
  return 1;
}

function isExecutedDirectly() {
  if (!process.argv[1]) return false;
  const selfPath = fileURLToPath(import.meta.url);
  try {
    return realpathSync(selfPath) === realpathSync(resolve(process.argv[1]));
  } catch {
    return selfPath === resolve(process.argv[1]);
  }
}

if (isExecutedDirectly()) {
  runLnsCli(process.argv.slice(2))
    .then((code) => process.exit(code))
    .catch((err) => {
      console.error(err.message);
      process.exit(1);
    });
}
