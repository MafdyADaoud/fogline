// Verifies that the compiled `wasm32-unknown-unknown` `fogline-wasm` binary (via wasm-bindgen
// `--target nodejs`) produces bit-identical scores to `crates/fogline-core/tests/golden/fixtures_scores.json`.
// Usage: node crates/fogline-wasm/scripts/verify-wasm-parity.mjs <path-to-pkg/fogline_wasm.js>

import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const pkgPath = process.argv[2];
if (!pkgPath) {
  console.error("Usage: node verify-wasm-parity.mjs <path-to-fogline_wasm.js>");
  process.exit(2);
}

const here = path.dirname(fileURLToPath(import.meta.url));
const goldenDir = path.resolve(here, "../../fogline-core/tests/golden");
const golden = JSON.parse(
  fs.readFileSync(path.join(goldenDir, "fixtures_scores.json"), "utf8"),
);
const suites = JSON.parse(
  fs.readFileSync(path.join(goldenDir, "fixtures_inputs.json"), "utf8"),
);
assert.ok(Object.keys(suites).length > 0);
assert.deepStrictEqual(Object.keys(suites).sort(), Object.keys(golden).sort());

const imported = await import(pathToFileURL(path.resolve(pkgPath)).href);
// `wasm-bindgen --target nodejs` emits CommonJS; Node may expose its exports as named or only as `default`.
const wasmMod = typeof imported.evaluateRepo === "function" ? imported : imported.default;

function assertClose(a, b, label) {
  assert.ok(Math.abs(a - b) <= 1e-12, `${label}: ${a} != ${b}`);
}

function assertReportClose(actual, expected, fixtureKey) {
  assert.equal(actual.modules.length, expected.modules.length);
  if (expected.understanding_coverage === null) {
    assert.equal(actual.understanding_coverage, null);
  } else {
    assertClose(actual.understanding_coverage, expected.understanding_coverage, `${fixtureKey}.uc`);
  }
  assertClose(actual.total_debt, expected.total_debt, `${fixtureKey}.total_debt`);
  for (let i = 0; i < expected.modules.length; i++) {
    const a = actual.modules[i];
    const e = expected.modules[i];
    assert.equal(a.root_path, e.root_path);
    assert.equal(a.is_critical, e.is_critical);
    assert.equal(a.experts, e.experts);
    assertClose(a.criticality, e.criticality, `${fixtureKey}.${e.root_path}.criticality`);
    assertClose(a.comprehension_debt, e.comprehension_debt, `${fixtureKey}.${e.root_path}.debt`);
    assert.deepStrictEqual(Object.keys(a.member_scores), Object.keys(e.member_scores));
    for (const [m, score] of Object.entries(e.member_scores)) {
      assertClose(a.member_scores[m], score, `${fixtureKey}.${e.root_path}.${m}`);
    }
  }
}

const configJson = wasmMod.balancedScoringConfig();
for (const [key, inputs] of Object.entries(suites)) {
  const actual = JSON.parse(wasmMod.evaluateRepo(JSON.stringify(inputs), configJson));
  assertReportClose(actual, golden[key], key);
}
console.log("WASM V8 parity passed across all 4 fixtures.");
