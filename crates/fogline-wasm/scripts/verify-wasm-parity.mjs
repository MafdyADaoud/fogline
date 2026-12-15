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
const goldenPath = path.resolve(
  here,
  "../../fogline-core/tests/golden/fixtures_scores.json",
);
const golden = JSON.parse(fs.readFileSync(goldenPath, "utf8"));
const imported = await import(pathToFileURL(path.resolve(pkgPath)).href);
// `wasm-bindgen --target nodejs` emits CommonJS; Node may expose its exports as named or only as `default`.
const wasmMod = typeof imported.evaluateRepo === "function" ? imported : imported.default;

const sig = (kind, quality, age_days, lines_changed_since) => ({
  kind,
  quality,
  age_days,
  lines_changed_since,
});

const suites = {
  git_ai_notes: [
    {
      root_path: "src/calc.rs",
      line_count: 12,
      ai_share: 8 / 12,
      criticality_inputs: { churn: 0.2, incidents: 0, fanin: 0, override_boost: 0 },
      listed_critical: false,
      member_signals: [
        {
          member_id: "bob@example.com",
          signals: [
            sig("authored_ai_accepted", 1.0, 2.0, 0),
            sig("authored_human", 4 / 12, 2.0, 0),
          ],
        },
      ],
    },
    {
      root_path: "src/fmt.rs",
      line_count: 8,
      ai_share: 1.0,
      criticality_inputs: { churn: 0.1, incidents: 0, fanin: 0, override_boost: 0 },
      listed_critical: false,
      member_signals: [
        {
          member_id: "carol@example.com",
          signals: [sig("authored_ai_accepted", 1.0, 1.0, 0)],
        },
      ],
    },
  ],
  ai_trailers: [
    {
      root_path: "src/retry.rs",
      line_count: 8,
      ai_share: 1.0,
      criticality_inputs: { churn: 0, incidents: 0, fanin: 0, override_boost: 0 },
      listed_critical: false,
      member_signals: [
        {
          member_id: "bob@example.com",
          signals: [sig("authored_ai_accepted", 1.0, 2.0, 0)],
        },
      ],
    },
    {
      root_path: "src/metrics.rs",
      line_count: 7,
      ai_share: 1.0,
      criticality_inputs: { churn: 0, incidents: 0, fanin: 0, override_boost: 0 },
      listed_critical: false,
      member_signals: [
        {
          member_id: "carol@example.com",
          signals: [sig("authored_ai_accepted", 1.0, 1.0, 0)],
        },
      ],
    },
  ],
  single_expert_critical: [
    {
      root_path: "src/payments",
      line_count: 20,
      ai_share: 0.0,
      criticality_inputs: { churn: 0.8, incidents: 0.5, fanin: 0.5, override_boost: 0 },
      listed_critical: true,
      member_signals: [
        {
          member_id: "alice@example.com",
          signals: [
            // Alice is src/payments' only author, so her own later commits don't fade her
            // evidence (#75). Keep in sync with golden_fixtures.rs and parity.rs until #63.
            sig("authored_human", 1.0, 1.0, 0),
            sig("authored_human", 1.0, 2.0, 0),
            sig("authored_human", 1.0, 3.0, 0),
          ],
        },
      ],
    },
    {
      root_path: "src/auth",
      line_count: 15,
      ai_share: 0.0,
      criticality_inputs: { churn: 0.5, incidents: 0.5, fanin: 0.5, override_boost: 0 },
      listed_critical: true,
      member_signals: [
        {
          member_id: "alice@example.com",
          signals: [
            sig("authored_human", 1.0, 2.0, 0),
            sig("review_substantive", 1.0, 1.0, 0),
            sig("explain_back", 1.0, 1.0, 0),
          ],
        },
        {
          member_id: "bob@example.com",
          signals: [
            sig("authored_human", 1.0, 1.0, 0),
            sig("explain_back", 1.0, 1.0, 0),
          ],
        },
      ],
    },
    {
      root_path: "src/app",
      line_count: 10,
      ai_share: 0.0,
      criticality_inputs: { churn: 0.2, incidents: 0, fanin: 0, override_boost: 0 },
      listed_critical: false,
      member_signals: [
        {
          member_id: "alice@example.com",
          signals: [sig("authored_human", 1.0, 3.0, 0)],
        },
      ],
    },
    {
      root_path: "src/util",
      line_count: 10,
      ai_share: 0.0,
      criticality_inputs: { churn: 0, incidents: 0, fanin: 0, override_boost: 0 },
      listed_critical: false,
      member_signals: [
        {
          member_id: "alice@example.com",
          signals: [sig("authored_human", 1.0, 3.0, 0)],
        },
      ],
    },
  ],
  multi_language: [
    "services/billing",
    "apps/web",
    "ml/ranker",
    "cmd/gateway",
    "services/ledger",
    "services/notify",
  ].map((root_path, idx) => ({
    root_path,
    line_count: 20,
    ai_share: 0.0,
    criticality_inputs: { churn: 0, incidents: 0, fanin: 0, override_boost: 0 },
    listed_critical: false,
    member_signals: [
      {
        member_id: idx < 3 ? "alice@example.com" : "bob@example.com",
        signals: [sig("authored_human", 1.0, 1.0, 0)],
      },
    ],
  })),
};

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
