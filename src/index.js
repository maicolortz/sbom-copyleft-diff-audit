/* L2D-09 — Local SBOM (CycloneDX / SPDX) Diff & Copyleft License Risk Auditor
 * Strict offline logic (connect-src 'none'). Supports CycloneDX 1.4/1.5 & SPDX 2.2/2.3 JSON. */
(function (root) {
  "use strict";

  var DEFAULT_POLICY = {
    high_strong_copyleft: [
      "AGPL-3.0", "AGPL-3.0-only", "AGPL-3.0-or-later", "AGPL-1.0",
      "GPL-3.0", "GPL-3.0-only", "GPL-3.0-or-later",
      "GPL-2.0", "GPL-2.0-only", "GPL-2.0-or-later", "GPL-1.0",
      "SSPL-1.0"
    ],
    medium_weak_copyleft: [
      "LGPL", "LGPL-2.1", "LGPL-2.1-only", "LGPL-2.1-or-later",
      "LGPL-3.0", "LGPL-3.0-only", "LGPL-3.0-or-later",
      "MPL-2.0", "EPL-2.0", "EPL-1.0", "CDDL-1.0"
    ],
    permissive: [
      "MIT", "Apache-2.0", "BSD-3-Clause", "BSD-2-Clause",
      "ISC", "Unlicense", "CC0-1.0", "0BSD", "Zlib", "Python-2.0"
    ],
    unknown_tokens: ["NOASSERTION", "NONE", "UNKNOWN", ""]
  };

  var RISK_RANK = { PERMISSIVE: 1, MEDIUM: 2, UNKNOWN: 3, HIGH: 4 };
  var RISK_LABELS = {
    HIGH: "HIGH RISK STRONG COPYLEFT",
    MEDIUM: "MEDIUM WEAK COPYLEFT",
    UNKNOWN: "UNKNOWN / NOASSERTION",
    PERMISSIVE: "PERMISSIVE"
  };

  function clonePolicy(p) {
    return JSON.parse(JSON.stringify(p || DEFAULT_POLICY));
  }

  function owaspCsvCell(val) {
    var s = String(val === undefined || val === null ? "" : val);
    var trimmed = s.replace(/^ +/, "");
    if (/^[=+\-@\t\r]/.test(s) || /^[=+\-@\t\r]/.test(trimmed)) s = "'" + s;
    return '"' + s.replace(/"/g, '""') + '"';
  }

  function normalizeKey(name, group, purl) {
    if (purl && typeof purl === "string") {
      var noQual = purl.split("?")[0].split("#")[0];
      var atIdx = noQual.lastIndexOf("@");
      if (atIdx > 4) return noQual.slice(0, atIdx).toLowerCase();
      return noQual.toLowerCase();
    }
    var g = group ? String(group).trim() + "/" : "";
    return (g + String(name || "").trim()).toLowerCase();
  }

  function extractCycloneDxLicense(comp) {
    var lics = Array.isArray(comp.licenses) ? comp.licenses : [];
    var parts = [];
    lics.forEach(function (entry) {
      if (!entry || typeof entry !== "object") return;
      if (entry.expression) parts.push(String(entry.expression).trim());
      else if (entry.license && entry.license.id) parts.push(String(entry.license.id).trim());
      else if (entry.license && entry.license.name) parts.push(String(entry.license.name).trim());
    });
    return parts.filter(Boolean).join(" OR ") || "NOASSERTION";
  }

  function extractSpdxPurl(pkg) {
    var refs = Array.isArray(pkg.externalRefs) ? pkg.externalRefs : [];
    for (var i = 0; i < refs.length; i++) {
      var r = refs[i];
      if (r && (r.referenceType === "purl" || (typeof r.referenceLocator === "string" && r.referenceLocator.indexOf("pkg:") === 0))) {
        return String(r.referenceLocator || "").trim();
      }
    }
    return "";
  }

  function parseSbom(input) {
    var doc = typeof input === "string" ? JSON.parse(input) : input;
    if (!doc || typeof doc !== "object") throw new Error("SBOM must be a JSON object.");

    var components = [];
    var format = "UNKNOWN";
    var specVersion = "";

    if (doc.bomFormat === "CycloneDX" || Array.isArray(doc.components)) {
      format = "CycloneDX";
      specVersion = String(doc.specVersion || "1.x");
      (doc.components || []).forEach(function (c) {
        if (!c || !c.name) return;
        var purl = String(c.purl || "").trim();
        var group = String(c.group || "").trim();
        var name = String(c.name || "").trim();
        components.push({
          key: normalizeKey(name, group, purl),
          name: group ? (group + "/" + name) : name,
          version: String(c.version || "0.0.0").trim(),
          purl: purl,
          license: extractCycloneDxLicense(c),
          source_format: "CycloneDX"
        });
      });
    } else if ((typeof doc.spdxVersion === "string" && doc.spdxVersion.toUpperCase().indexOf("SPDX") === 0) || Array.isArray(doc.packages)) {
      format = "SPDX";
      specVersion = String(doc.spdxVersion || "SPDX-2.x");
      (doc.packages || []).forEach(function (p) {
        if (!p || !p.name) return;
        var purl = extractSpdxPurl(p);
        var name = String(p.name || "").trim();
        var concluded = String(p.licenseConcluded || "").trim();
        var declared = String(p.licenseDeclared || "").trim();
        var lic = concluded;
        if (!lic || lic.toUpperCase() === "NOASSERTION" || lic.toUpperCase() === "NONE") {
          lic = (declared && declared.toUpperCase() !== "NONE") ? declared : (concluded || declared || "NOASSERTION");
        }
        components.push({
          key: normalizeKey(name, "", purl),
          name: name,
          version: String(p.versionInfo || "0.0.0").trim(),
          purl: purl,
          license: lic,
          source_format: "SPDX"
        });
      });
    } else {
      throw new Error("Unrecognized JSON schema: expected CycloneDX components[] or SPDX packages[].");
    }

    var deduped = {};
    components.forEach(function (c) { deduped[c.key] = c; });
    return {
      format: format,
      specVersion: specVersion,
      name: String(doc.name || (doc.metadata && doc.metadata.component && doc.metadata.component.name) || ""),
      components: Object.keys(deduped).map(function (k) { return deduped[k]; })
    };
  }

  function tokenizeExpression(expr) {
    var cleaned = String(expr || "").replace(/[()]/g, " ").trim();
    if (!cleaned) return [""];
    return cleaned.split(/\s+(?:OR|AND|WITH)\s+/i).map(function (t) { return t.trim(); }).filter(Boolean);
  }

  function classifySingleToken(token, policy) {
    var pol = policy || DEFAULT_POLICY;
    var tok = String(token || "").trim();
    var up = tok.toUpperCase();

    var unk = (pol.unknown_tokens || DEFAULT_POLICY.unknown_tokens).map(function (x) { return String(x).toUpperCase(); });
    if (!tok || unk.indexOf(up) >= 0) return "UNKNOWN";

    var high = (pol.high_strong_copyleft || DEFAULT_POLICY.high_strong_copyleft).map(function (x) { return String(x).toUpperCase(); });
    for (var i = 0; i < high.length; i++) {
      if (up === high[i] || up.indexOf(high[i]) === 0) return "HIGH";
    }
    var med = (pol.medium_weak_copyleft || DEFAULT_POLICY.medium_weak_copyleft).map(function (x) { return String(x).toUpperCase(); });
    for (var j = 0; j < med.length; j++) {
      if (up === med[j] || up.indexOf(med[j]) === 0) return "MEDIUM";
    }
    var perm = (pol.permissive || DEFAULT_POLICY.permissive).map(function (x) { return String(x).toUpperCase(); });
    for (var k = 0; k < perm.length; k++) {
      if (up === perm[k]) return "PERMISSIVE";
    }
    return "UNKNOWN";
  }

  function classifyLicense(expr, policy) {
    var tokens = tokenizeExpression(expr);
    var worst = "PERMISSIVE";
    var worstRank = 0;
    tokens.forEach(function (t) {
      var cls = classifySingleToken(t, policy);
      if (RISK_RANK[cls] > worstRank) {
        worstRank = RISK_RANK[cls];
        worst = cls;
      }
    });
    if (!worstRank) worst = "UNKNOWN";
    return {
      risk: worst,
      label: RISK_LABELS[worst],
      compound: tokens.length > 1
    };
  }

  function normLicForCompare(expr) {
    return String(expr || "").trim().toUpperCase().replace(/\s+/g, " ");
  }

  function formatSpecLabel(parsed) {
    if (!parsed) return "—";
    var ver = String(parsed.specVersion || "").trim();
    if (ver && ver.toUpperCase().indexOf(parsed.format.toUpperCase()) === 0) return ver;
    return parsed.format + (ver ? " " + ver : "");
  }

  function diffSboms(baseParsed, relParsed, policy) {
    var baseMap = {};
    var relMap = {};
    (baseParsed ? baseParsed.components : []).forEach(function (c) { baseMap[c.key] = c; });
    (relParsed ? relParsed.components : []).forEach(function (c) { relMap[c.key] = c; });

    var allKeys = {};
    Object.keys(baseMap).forEach(function (k) { allKeys[k] = true; });
    Object.keys(relMap).forEach(function (k) { allKeys[k] = true; });

    var rows = [];
    Object.keys(allKeys).sort().forEach(function (key) {
      var b = baseMap[key] || null;
      var r = relMap[key] || null;
      var licForRisk = r ? r.license : b.license;
      var cls = classifyLicense(licForRisk, policy);
      var diffStatus = "UNCHANGED";
      var licenseChanged = false;
      var versionChanged = false;

      if (!b && r) {
        diffStatus = "ADDED";
      } else if (b && !r) {
        diffStatus = "REMOVED";
      } else {
        licenseChanged = normLicForCompare(b.license) !== normLicForCompare(r.license);
        versionChanged = b.version !== r.version;
        if (licenseChanged) diffStatus = "LICENSE_CHANGED";
        else if (versionChanged) diffStatus = "UPGRADED";
        else diffStatus = "UNCHANGED";
      }

      rows.push({
        key: key,
        name: r ? r.name : b.name,
        purl: (r && r.purl) || (b && b.purl) || "",
        diff_status: diffStatus,
        version_changed: versionChanged,
        license_changed: licenseChanged,
        base_version: b ? b.version : "—",
        rel_version: r ? r.version : "—",
        base_license: b ? b.license : "—",
        rel_license: r ? r.license : "—",
        risk: cls.risk,
        risk_label: cls.label,
        compound: cls.compound
      });
    });

    var summary = {
      baseline_count: baseParsed ? baseParsed.components.length : 0,
      release_count: relParsed ? relParsed.components.length : 0,
      baseline_format: formatSpecLabel(baseParsed),
      release_format: formatSpecLabel(relParsed),
      high_count: 0,
      medium_count: 0,
      unknown_count: 0,
      permissive_count: 0,
      added_count: 0,
      removed_count: 0,
      upgraded_count: 0,
      license_changed_count: 0,
      unchanged_count: 0
    };

    rows.forEach(function (row) {
      if (row.diff_status === "ADDED") summary.added_count++;
      else if (row.diff_status === "REMOVED") summary.removed_count++;
      else if (row.diff_status === "UPGRADED") summary.upgraded_count++;
      else if (row.diff_status === "LICENSE_CHANGED") summary.license_changed_count++;
      else summary.unchanged_count++;

      if (row.diff_status !== "REMOVED") {
        if (row.risk === "HIGH") summary.high_count++;
        else if (row.risk === "MEDIUM") summary.medium_count++;
        else if (row.risk === "UNKNOWN") summary.unknown_count++;
        else summary.permissive_count++;
      }
    });

    var sortOrder = { LICENSE_CHANGED: 0, ADDED: 1, UPGRADED: 2, REMOVED: 3, UNCHANGED: 4 };
    rows.sort(function (a, b) {
      var rDiff = RISK_RANK[b.risk] - RISK_RANK[a.risk];
      if (a.diff_status !== b.diff_status) return sortOrder[a.diff_status] - sortOrder[b.diff_status];
      if (rDiff !== 0) return rDiff;
      return a.name.localeCompare(b.name);
    });

    return { rows: rows, summary: summary };
  }

  function buildDemoPair() {
    var baselineCycloneDx = {
      bomFormat: "CycloneDX",
      specVersion: "1.5",
      version: 1,
      metadata: { component: { name: "acme-billing-api", version: "2.3.0" } },
      components: [
        { type: "library", name: "express", version: "4.18.2", purl: "pkg:npm/express@4.18.2", licenses: [{ license: { id: "MIT" } }] },
        { type: "library", name: "lodash", version: "4.17.20", purl: "pkg:npm/lodash@4.17.20", licenses: [{ license: { id: "MIT" } }] },
        { type: "library", group: "org.apache.commons", name: "commons-lang3", version: "3.12.0", purl: "pkg:maven/org.apache.commons/commons-lang3@3.12.0", licenses: [{ license: { id: "Apache-2.0" } }] },
        { type: "library", name: "pg", version: "8.11.0", purl: "pkg:npm/pg@8.11.0", licenses: [{ license: { id: "MIT" } }] },
        { type: "library", name: "redis-cache-bridge", version: "1.4.0", purl: "pkg:npm/redis-cache-bridge@1.4.0", licenses: [{ license: { id: "BSD-3-Clause" } }] },
        { type: "library", name: "pdf-engine-core", version: "3.1.0", purl: "pkg:npm/pdf-engine-core@3.1.0", licenses: [{ license: { id: "Apache-2.0" } }] },
        { type: "library", name: "sharp-legacy", version: "0.31.1", purl: "pkg:npm/sharp-legacy@0.31.1", licenses: [{ license: { id: "Apache-2.0" } }] },
        { type: "library", name: "yaml-loader", version: "4.0.0", purl: "pkg:npm/yaml-loader@4.0.0", licenses: [{ license: { id: "ISC" } }] },
        { type: "library", name: "libchardet-bind", version: "2.0.1", purl: "pkg:npm/libchardet-bind@2.0.1", licenses: [{ license: { id: "LGPL-2.1-only" } }] },
        { type: "library", name: "deprecated-xml", version: "0.9.4", purl: "pkg:npm/deprecated-xml@0.9.4", licenses: [{ license: { id: "BSD-3-Clause" } }] }
      ]
    };

    var releaseSpdx = {
      spdxVersion: "SPDX-2.3",
      dataLicense: "CC0-1.0",
      SPDXID: "SPDXRef-DOCUMENT",
      name: "acme-billing-api-v2.4.0",
      packages: [
        { name: "express", versionInfo: "4.19.2", licenseConcluded: "MIT", externalRefs: [{ referenceType: "purl", referenceLocator: "pkg:npm/express@4.19.2" }] },
        { name: "lodash", versionInfo: "4.17.21", licenseConcluded: "MIT", externalRefs: [{ referenceType: "purl", referenceLocator: "pkg:npm/lodash@4.17.21" }] },
        { name: "commons-lang3", versionInfo: "3.14.0", licenseConcluded: "Apache-2.0", externalRefs: [{ referenceType: "purl", referenceLocator: "pkg:maven/org.apache.commons/commons-lang3@3.14.0" }] },
        { name: "pg", versionInfo: "8.11.0", licenseConcluded: "MIT", externalRefs: [{ referenceType: "purl", referenceLocator: "pkg:npm/pg@8.11.0" }] },
        { name: "redis-cache-bridge", versionInfo: "2.0.0", licenseConcluded: "SSPL-1.0", externalRefs: [{ referenceType: "purl", referenceLocator: "pkg:npm/redis-cache-bridge@2.0.0" }] },
        { name: "pdf-engine-core", versionInfo: "4.0.0", licenseConcluded: "AGPL-3.0-only", externalRefs: [{ referenceType: "purl", referenceLocator: "pkg:npm/pdf-engine-core@4.0.0" }] },
        { name: "sharp-legacy", versionInfo: "0.31.1", licenseConcluded: "Apache-2.0", externalRefs: [{ referenceType: "purl", referenceLocator: "pkg:npm/sharp-legacy@0.31.1" }] },
        { name: "yaml-loader", versionInfo: "4.0.0", licenseConcluded: "ISC", externalRefs: [{ referenceType: "purl", referenceLocator: "pkg:npm/yaml-loader@4.0.0" }] },
        { name: "libchardet-bind", versionInfo: "2.0.1", licenseConcluded: "LGPL-2.1-only", externalRefs: [{ referenceType: "purl", referenceLocator: "pkg:npm/libchardet-bind@2.0.1" }] },
        { name: "gpl-export-plugin", versionInfo: "1.2.0", licenseConcluded: "GPL-3.0-or-later", externalRefs: [{ referenceType: "purl", referenceLocator: "pkg:npm/gpl-export-plugin@1.2.0" }] },
        { name: "geo-codec-mpl", versionInfo: "1.0.4", licenseConcluded: "MPL-2.0", externalRefs: [{ referenceType: "purl", referenceLocator: "pkg:npm/geo-codec-mpl@1.0.4" }] },
        { name: "eclipse-bridge-core", versionInfo: "2.3.1", licenseConcluded: "EPL-2.0", externalRefs: [{ referenceType: "purl", referenceLocator: "pkg:npm/eclipse-bridge-core@2.3.1" }] },
        { name: "internal-custom-parser", versionInfo: "0.4.0", licenseConcluded: "NOASSERTION", externalRefs: [{ referenceType: "purl", referenceLocator: "pkg:npm/internal-custom-parser@0.4.0" }] }
      ]
    };

    return { baseline: baselineCycloneDx, release: releaseSpdx };
  }

  function toCsv(rows) {
    var header = ["name", "purl", "diff_status", "base_version", "rel_version", "base_license", "rel_license", "risk", "risk_label"];
    var lines = [header.map(owaspCsvCell).join(",")];
    rows.forEach(function (r) {
      lines.push([r.name, r.purl, r.diff_status, r.base_version, r.rel_version, r.base_license, r.rel_license, r.risk, r.risk_label].map(owaspCsvCell).join(","));
    });
    return lines.join("\n");
  }

  function toComplianceReport(diffRes, policy) {
    return {
      schema: "mao-sbom-compliance-report-v1",
      generated_at: new Date().toISOString(),
      disclaimer: "Automated engineering triage aid, not legal counsel opinion.",
      summary: diffRes.summary,
      policy: policy,
      findings: diffRes.rows
    };
  }

  var api = {
    DEFAULT_POLICY: DEFAULT_POLICY,
    RISK_LABELS: RISK_LABELS,
    owaspCsvCell: owaspCsvCell,
    parseSbom: parseSbom,
    classifyLicense: classifyLicense,
    diffSboms: diffSboms,
    buildDemoPair: buildDemoPair,
    toCsv: toCsv,
    toComplianceReport: toComplianceReport
  };

  root.SbomAuditor = api;
  if (typeof module !== "undefined" && module.exports) module.exports = api;

})(typeof globalThis !== "undefined" ? globalThis : this);
