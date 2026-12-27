# sbom-copyleft-diff-audit

![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)
![Node.js >=18](https://img.shields.io/badge/node-%3E%3D18-brightgreen.svg)
![Dependencies: 0](https://img.shields.io/badge/dependencies-0-informational.svg)
![Network: Offline](https://img.shields.io/badge/network-offline%20local-black.svg)

Zero-dependency Node.js CLI and pure-JavaScript SBOM license compliance auditor. Parses both CycloneDX (`1.4`/`1.5`/`1.6`) and SPDX (`2.2`/`2.3`) JSON SBOMs offline, cross-diffs baseline vs. release packages by normalized `purl`/name, conservatively evaluates compound SPDX license expressions (`OR`/`AND`), classifies strong copyleft (`AGPL`/`GPL`/`SSPL`), weak copyleft (`LGPL`/`MPL`/`EPL`), unknown (`NOASSERTION`), and permissive licenses, and exports formula-safe CSV registers and structured JSON compliance reports.

- **Interactive Browser Auditor (`$0.00 USD`):** [Local SBOM (CycloneDX / SPDX) Diff & Copyleft License Risk Auditor](https://tools.universomaoai.com/tools/sbom-license-auditor/)

## Quickstart

```bash
git clone https://github.com/maicolortz/sbom-copyleft-diff-audit.git
cd sbom-copyleft-diff-audit
node --test

# Diff bundled CycloneDX 1.5 baseline against SPDX 2.3 release SBOM
node bin/cli.js --demo

# Export formula-safe CSV diff or JSON compliance report
node bin/cli.js --demo --csv > sbom-license-diff.csv
node bin/cli.js --demo --json > sbom-compliance-report.json

# Gate a release SBOM against a baseline in CI (exits code 2 on strong copyleft)
node bin/cli.js ./release.spdx.json --baseline ./baseline.cdx.json --fail-on high --json
```

## Worked Output (`node bin/cli.js --demo` — `CycloneDX 1.5` (`10` pkgs) -> `SPDX-2.3` (`13` pkgs))

| Package | Diff Status | Release License | Risk Tier |
| :--- | :--- | :--- | :--- |
| `pdf-engine-core` | `LICENSE_CHANGED` | `AGPL-3.0-only` *(was `Apache-2.0`)* | `HIGH` |
| `redis-cache-bridge` | `LICENSE_CHANGED` | `SSPL-1.0` | `HIGH` |
| `gpl-export-plugin` | `ADDED` | `GPL-3.0-or-later` | `HIGH` |
| `internal-custom-parser` | `ADDED` | `NOASSERTION` | `UNKNOWN` |
| `eclipse-bridge-core` | `ADDED` | `EPL-2.0` | `MEDIUM` |
| `geo-codec-mpl` | `ADDED` | `MPL-2.0` | `MEDIUM` |
| `libchardet-bind` | `UNCHANGED` | `LGPL-2.1-only` | `MEDIUM` |
| `commons-lang3`, `express`, `lodash` | `UPGRADED` | `Apache-2.0` / `MIT` | `PERMISSIVE` |
| `pg`, `sharp-legacy`, `yaml-loader` | `UNCHANGED` | `MIT` / `Apache-2.0` / `ISC` | `PERMISSIVE` |
| `deprecated-xml` | `REMOVED` | — | `PERMISSIVE` |

- Summary: `HIGH(copyleft)=3`, `MEDIUM=3`, `UNKNOWN=1`, `PERMISSIVE=6` (`added=4`, `removed=1`, `upgraded=3`, `license_changed=2`).

## Programmatic Node.js API

```javascript
const sbom = require("./src/index.js");

const pair = sbom.buildDemoPair();
const diff = sbom.diffSboms(sbom.parseSbom(pair.baseline), sbom.parseSbom(pair.release), sbom.DEFAULT_POLICY);
console.log(diff.summary);
```

## Browser Tool & Offline Pack (Explicit USD)

| Edition | Pricing (One-Time USD) | Included Capabilities |
| :--- | :--- | :--- |
| **MIT Open-Source CLI (`this repo`)** | `$0.00 USD` | CycloneDX/SPDX parser, cross-format SBOM diff, copyleft risk classification, CSV/JSON reports |
| **Local Browser Auditor** | `$0.00 USD` | RAM-only browser diff table with custom policy editor (`connect-src 'none'`, zero telemetry) |
| **Team Policy / M&A Sign-Off Pack** | `$39.00 USD` – `$99.00 USD` | Team License Policy Pack (`$39.00 USD`) and M&A Legal Sign-Off Pack (`$99.00 USD`) with CI triage SOPs |

- Launch the browser auditor or inspect Offline Packs: [https://tools.universomaoai.com/tools/sbom-license-auditor/](https://tools.universomaoai.com/tools/sbom-license-auditor/)

## License

MIT License. See [LICENSE](./LICENSE).
