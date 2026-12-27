#!/usr/bin/env node
"use strict";

const fs = require("node:fs");
const path = require("node:path");
const engine = require("../src/index.js");

function printHelp() {
  console.log([
    "sbom-copyleft-diff-audit — Offline CycloneDX / SPDX SBOM Diff & Copyleft License Risk CLI",
    "",
    "Usage:",
    "  sbom-copyleft-diff-audit --demo [--csv] [--json]",
    "  sbom-copyleft-diff-audit <release-sbom.json> [--baseline baseline-sbom.json] [--csv] [--fail-on high|medium] [--json]",
    "",
    "Options:",
    "  --demo                Diff bundled CycloneDX 1.5 baseline against SPDX 2.3 release SBOM",
    "  --baseline <path>     Baseline SBOM JSON (CycloneDX or SPDX) to diff against release",
    "  --csv                 Emit formula-safe CSV diff register to stdout",
    "  --fail-on <tier>      Exit code 2 if release introduces high (strong copyleft) or medium risks",
    "  --json                Emit machine-readable compliance report JSON to stdout",
    "  -h, --help            Show this help message",
    "",
    "Browser UI ($0.00 USD) & Team / M&A Policy Pack ($39.00 USD - $99.00 USD):",
    "  https://tools.universomaoai.com/tools/sbom-license-auditor/"
  ].join("\n"));
}

function parseArgs(argv) {
  const opts = { demo: false, json: false, csv: false, failOn: null, help: false, baseline: null, file: null };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--demo") opts.demo = true;
    else if (a === "--json") opts.json = true;
    else if (a === "--csv") opts.csv = true;
    else if (a === "-h" || a === "--help") opts.help = true;
    else if (a === "--baseline" && argv[i + 1]) opts.baseline = argv[++i];
    else if (a === "--fail-on" && argv[i + 1]) opts.failOn = String(argv[++i]).toLowerCase();
    else if (!a.startsWith("-") && !opts.file) opts.file = a;
    else throw new Error("Unknown argument: " + a);
  }
  return opts;
}

function formatTable(diffRes) {
  const s = diffRes.summary;
  const lines = [
    "sbom-copyleft-diff-audit — SBOM License & Copyleft Diff",
    "========================================================================================",
    "Baseline: " + s.baseline_format + " (" + s.baseline_count + " pkgs) -> Release: " + s.release_format + " (" + s.release_count + " pkgs)",
    "Risk Tiers: HIGH(copyleft)=" + s.high_count + " | MEDIUM=" + s.medium_count + " | UNKNOWN=" + s.unknown_count + " | PERMISSIVE=" + s.permissive_count,
    "Changes:    added=" + s.added_count + " | removed=" + s.removed_count + " | upgraded=" + s.upgraded_count + " | license_changed=" + s.license_changed_count,
    "",
    "Package                  | Change          | Release License          | Risk Tier",
    "-------------------------+-----------------+--------------------------+-----------"
  ];
  for (const r of diffRes.rows) {
    lines.push(
      String(r.name).slice(0, 24).padEnd(24) + " | " +
      String(r.diff_status).slice(0, 15).padEnd(15) + " | " +
      String(r.rel_license || "(removed)").slice(0, 24).padEnd(24) + " | " +
      String(r.risk)
    );
  }
  lines.push(
    "",
    "Browser UI ($0.00 USD) & Team / M&A Policy Pack ($39.00 USD - $99.00 USD):",
    "  https://tools.universomaoai.com/tools/sbom-license-auditor/"
  );
  return lines.join("\n");
}

function main() {
  const opts = parseArgs(process.argv.slice(2));
  if (opts.help || (!opts.demo && !opts.file)) {
    printHelp();
    process.exit(opts.help ? 0 : 1);
  }

  let baseParsed;
  let relParsed;

  if (opts.demo) {
    const pair = engine.buildDemoPair();
    baseParsed = engine.parseSbom(pair.baseline);
    relParsed = engine.parseSbom(pair.release);
  } else {
    const relRaw = fs.readFileSync(path.resolve(opts.file), "utf8");
    relParsed = engine.parseSbom(relRaw);
    if (opts.baseline) {
      const baseRaw = fs.readFileSync(path.resolve(opts.baseline), "utf8");
      baseParsed = engine.parseSbom(baseRaw);
    } else {
      baseParsed = { format: "empty", specVersion: "0", components: [] };
    }
  }

  const diffRes = engine.diffSboms(baseParsed, relParsed, engine.DEFAULT_POLICY);

  if (opts.csv) {
    process.stdout.write(engine.toCsv(diffRes.rows));
  } else if (opts.json) {
    console.log(JSON.stringify(engine.toComplianceReport(diffRes, engine.DEFAULT_POLICY), null, 2));
  } else {
    console.log(formatTable(diffRes));
  }

  if (opts.failOn === "high" && diffRes.summary.high_count > 0) process.exit(2);
  if (opts.failOn === "medium" && (diffRes.summary.high_count > 0 || diffRes.summary.medium_count > 0)) process.exit(2);
}

try {
  main();
} catch (err) {
  console.error("Error:", err && err.message ? err.message : String(err));
  process.exit(1);
}
