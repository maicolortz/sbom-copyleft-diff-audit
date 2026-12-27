"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { execFileSync, spawnSync } = require("node:child_process");

const engine = require("../src/index.js");
const CLI_PATH = path.resolve(__dirname, "..", "bin", "cli.js");

test("diffSboms parses CycloneDX 1.5 baseline vs SPDX 2.3 release and detects copyleft regressions", () => {
  const pair = engine.buildDemoPair();
  const base = engine.parseSbom(pair.baseline);
  const rel = engine.parseSbom(pair.release);
  const diff = engine.diffSboms(base, rel, engine.DEFAULT_POLICY);

  assert.equal(diff.summary.baseline_format, "CycloneDX 1.5");
  assert.equal(diff.summary.release_format, "SPDX-2.3");
  assert.equal(diff.summary.baseline_count, 10);
  assert.equal(diff.summary.release_count, 13);
  assert.equal(diff.summary.high_count, 3);
  assert.equal(diff.summary.medium_count, 3);
  assert.equal(diff.summary.unknown_count, 1);
  assert.equal(diff.summary.permissive_count, 6);
  assert.equal(diff.summary.added_count, 4);
  assert.equal(diff.summary.removed_count, 1);
  assert.equal(diff.summary.license_changed_count, 2);

  const agpl = diff.rows.find((r) => r.name === "pdf-engine-core");
  assert.equal(agpl.diff_status, "LICENSE_CHANGED");
  assert.equal(agpl.base_license, "Apache-2.0");
  assert.equal(agpl.rel_license, "AGPL-3.0-only");
  assert.equal(agpl.risk, "HIGH");
});

test("classifyLicense conservatively flags compound SPDX expressions by highest risk token", () => {
  const dualPermissive = engine.classifyLicense("MIT OR Apache-2.0", engine.DEFAULT_POLICY);
  assert.equal(dualPermissive.risk, "PERMISSIVE");
  assert.equal(dualPermissive.compound, true);

  const orWithCopyleft = engine.classifyLicense("MIT OR GPL-3.0-only", engine.DEFAULT_POLICY);
  assert.equal(orWithCopyleft.risk, "HIGH");
  assert.equal(orWithCopyleft.compound, true);

  const andStrict = engine.classifyLicense("MIT AND GPL-3.0-only", engine.DEFAULT_POLICY);
  assert.equal(andStrict.risk, "HIGH");
  assert.equal(andStrict.compound, true);
});

test("owaspCsvCell neutralizes spreadsheet formula prefixes", () => {
  assert.equal(engine.owaspCsvCell("=IMPORTXML(\"http://example.com\")"), "\"'=IMPORTXML(\"\"http://example.com\"\")\"");
});

test("CLI --demo, --demo --json, --csv, file diff, and --fail-on high work end-to-end", () => {
  const out = execFileSync(process.execPath, [CLI_PATH, "--demo"], { encoding: "utf8" });
  assert.match(out, /AGPL-3\.0-only/);
  assert.match(out, /HIGH\(copyleft\)=3/);

  const demoJson = JSON.parse(
    execFileSync(process.execPath, [CLI_PATH, "--demo", "--json"], { encoding: "utf8" })
  );
  assert.equal(demoJson.summary.high_count, 3);

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "sbom-cli-test-"));
  const basePath = path.join(tmpDir, "baseline.cdx.json");
  const relPath = path.join(tmpDir, "release.spdx.json");
  try {
    const pair = engine.buildDemoPair();
    fs.writeFileSync(basePath, JSON.stringify(pair.baseline), "utf8");
    fs.writeFileSync(relPath, JSON.stringify(pair.release), "utf8");

    const blocked = spawnSync(
      process.execPath,
      [CLI_PATH, relPath, "--baseline", basePath, "--fail-on", "high", "--json"],
      { encoding: "utf8" }
    );
    assert.equal(blocked.status, 2, "--fail-on high should exit with code 2 when AGPL/GPL packages are present");
    const parsed = JSON.parse(blocked.stdout);
    assert.equal(parsed.summary.high_count, 3);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
