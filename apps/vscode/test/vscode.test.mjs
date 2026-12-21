import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  BRIEF_CSP,
  UnfamiliarPromptController,
  buildModuleBrief,
  escapeHtml,
  renderBriefHtml,
} from "../out/src/brief.js";
import {
  classifyFogLevel,
  formatGutterHoverMarkdown,
  formatStatusBarText,
  formatStatusBarTooltip,
  gutterIconPath,
} from "../out/src/gutter.js";
import {
  parseIdeSnapshot,
  resolveModuleForFile,
  toWorkspaceRelativePath,
} from "../out/src/snapshot.js";
import { FoglineWasmEngine, defaultWasmPackagePath } from "../out/src/wasmEngine.js";

const here = path.dirname(fileURLToPath(import.meta.url));
const extRoot = path.resolve(here, "..");
const repoRoot = path.resolve(extRoot, "../..");

function sampleScoringConfig() {
  return {
    half_life_days: 90,
    tau: 1.5,
    expert_threshold: 0.6,
    min_experts: 2,
    critical_threshold: 0.5,
    critical_paths: ["src/pay/**"],
    weights: {
      authored_human: 1.0,
      authored_unknown: 0.5,
      explain_back: 0.9,
      authored_ai_accepted: 0.15,
    },
    criticality_weights: {
      churn: 0.4,
      incidents: 0.4,
      fanin: 0.2,
    },
  };
}

function sampleSnapshotObj(overrides = {}) {
  return {
    schema_version: 1,
    generated_at: 1765000000,
    repo_name: "demo-repo",
    scoring_config: sampleScoringConfig(),
    modules: [
      {
        root_path: "src/pay",
        language: "rust",
        files: ["src/pay/mod.rs", "src/pay/charge.rs"],
        line_count: 200,
        ai_share: 0.4,
        fan_in: 3,
        criticality_inputs: { churn: 0.9, incidents: 0.0, fanin: 1.0, override_boost: 0.0 },
        listed_critical: true,
        experts: 1,
        min_experts: 2,
        expert_threshold: 0.6,
        my_signals: [
          { kind: "explain_back", quality: 1.0, age_days: 5, lines_changed_since: 0 },
        ],
      },
      {
        root_path: "src/payments",
        language: "rust",
        files: ["src/payments/index.rs"],
        line_count: 80,
        ai_share: 0.1,
        fan_in: 0,
        criticality_inputs: { churn: 0.2, incidents: 0.0, fanin: 0.0, override_boost: 0.0 },
        listed_critical: false,
        experts: 0,
        min_experts: 2,
        expert_threshold: 0.6,
        my_signals: [],
      },
      {
        root_path: ".",
        language: "typescript",
        files: ["index.ts"],
        line_count: 20,
        ai_share: 0.0,
        fan_in: 0,
        criticality_inputs: { churn: 0.1, incidents: 0.0, fanin: 0.0, override_boost: 0.0 },
        listed_critical: false,
        experts: 0,
        min_experts: 2,
        expert_threshold: 0.6,
        my_signals: [],
      },
    ],
    ...overrides,
  };
}

test("parseIdeSnapshot validates schema and drops unexpected teammate fields", () => {
  const dirty = sampleSnapshotObj();
  dirty.teammate_emails = ["bob.secret@example.com"];
  dirty.modules[0].member_scores = { "bob.secret@example.com": 0.95 };
  dirty.modules[0].member_signals = [{ member_id: "bob.secret@example.com", signals: [] }];
  dirty.modules[0].best_score = 0.95;

  const snap = parseIdeSnapshot(JSON.stringify(dirty));
  const serialized = JSON.stringify(snap);

  assert.equal(snap.schema_version, 1);
  assert.equal(snap.repo_name, "demo-repo");
  assert.equal(snap.modules.length, 3);
  for (const needle of ["bob.secret", "member_scores", "member_signals", "best_score"]) {
    assert.ok(!serialized.includes(needle), `parsed snapshot must drop ${needle}`);
  }

  assert.throws(
    () => parseIdeSnapshot(JSON.stringify(sampleSnapshotObj({ schema_version: 99 }))),
    /Unsupported IDE snapshot schema_version/,
  );
  assert.throws(() => parseIdeSnapshot("{not json"), /Invalid snapshot JSON/);
});

test("resolveModuleForFile handles exact match, segment boundaries, Windows separators, and root fallback", () => {
  const snap = parseIdeSnapshot(JSON.stringify(sampleSnapshotObj()));

  // Exact match
  assert.equal(resolveModuleForFile(snap, "src/pay/charge.rs")?.root_path, "src/pay");
  // Windows separators and leading ./
  assert.equal(resolveModuleForFile(snap, ".\\src\\pay\\new_file.rs")?.root_path, "src/pay");
  // Segment boundary: src/pay must NOT swallow src/payments
  assert.equal(resolveModuleForFile(snap, "src/payments/other.rs")?.root_path, "src/payments");
  // Root fallback for top-level file
  assert.equal(resolveModuleForFile(snap, "other.ts")?.root_path, ".");
  // Reject traversal outside repo
  assert.equal(resolveModuleForFile(snap, "../secret.rs"), null);

  const wsRoot = path.join(repoRoot, "apps", "vscode");
  assert.equal(
    toWorkspaceRelativePath(wsRoot, path.join(wsRoot, "src", "brief.ts")),
    "src/brief.ts",
  );
  assert.equal(toWorkspaceRelativePath(wsRoot, path.join(repoRoot, "README.md")), null);
});

test("classifyFogLevel, hover markdown, status bar, and SVG assets behave accurately", () => {
  assert.equal(classifyFogLevel(0.6, 0.6), "clear");
  assert.equal(classifyFogLevel(0.95, 0.6), "clear");
  assert.equal(classifyFogLevel(0.01, 0.6), "misty");
  assert.equal(classifyFogLevel(0.59, 0.6), "misty");
  assert.equal(classifyFogLevel(0, 0.6), "fog");

  for (const level of ["clear", "misty", "fog"]) {
    assert.ok(fs.existsSync(gutterIconPath(extRoot, level)), `missing SVG for ${level}`);
  }

  const snap = parseIdeSnapshot(JSON.stringify(sampleSnapshotObj()));
  const evalResult = {
    module: snap.modules[0],
    myScore: 0.45,
    expertThreshold: 0.6,
    fogLevel: "misty",
    criticality: 0.56,
    isCritical: true,
    experts: 1,
    minExperts: 2,
    coverageGap: 1,
    comprehensionDebt: 0.56 * 1 * 1.4,
    aiShare: 0.4,
  };

  const hover = formatGutterHoverMarkdown(evalResult);
  assert.ok(hover.includes("Misty"));
  assert.ok(hover.includes("0.45"));
  assert.ok(hover.includes("0.60"));
  assert.ok(hover.includes("0.56"));
  assert.ok(hover.includes("40.0%"));
  assert.ok(hover.includes("1 / 2"));
  assert.ok(hover.includes("No teammate scores or names"));

  const status = formatStatusBarText(evalResult);
  assert.ok(status.includes("Misty (0.45/0.60)"));
  assert.ok(status.includes("AI 40%"));
  assert.ok(status.includes("1/2 experts"));

  const tooltip = formatStatusBarTooltip(evalResult);
  assert.ok(tooltip.includes("src/pay"));
  assert.ok(tooltip.includes("2-minute offline module brief"));
});

test("UnfamiliarPromptController throttles per session, respects Not Now, and persists mutes", () => {
  const controller = new UnfamiliarPromptController();

  // Never prompt on clear modules
  assert.equal(controller.shouldPrompt("src/clear", 0.6, 0.6), false);
  assert.equal(controller.shouldPrompt("src/clear", 0.9, 0.6), false);

  // Prompt once per unfamiliar module per session
  assert.equal(controller.shouldPrompt("src/pay", 0.2, 0.6), true);
  controller.markOffered("src/pay");
  assert.equal(controller.shouldPrompt("src/pay", 0.2, 0.6), false);

  // "Not Now" keeps module quiet for this session
  assert.equal(controller.shouldPrompt("src/auth", 0.0, 0.6), true);
  controller.markDismissed("src/auth");
  assert.equal(controller.shouldPrompt("src/auth", 0.0, 0.6), false);

  // "Mute Module" persists across sessions
  controller.muteModule("src/legacy");
  assert.deepEqual(controller.getMutedModules(), ["src/legacy"]);
  const nextSession = new UnfamiliarPromptController(controller.getMutedModules());
  assert.equal(nextSession.shouldPrompt("src/legacy", 0.0, 0.6), false);
  assert.equal(nextSession.shouldPrompt("src/pay", 0.2, 0.6), true);

  // Clearing mutes re-enables prompting
  nextSession.clearMuted();
  assert.deepEqual(nextSession.getMutedModules(), []);
  assert.equal(nextSession.shouldPrompt("src/legacy", 0.0, 0.6), true);
});

test("renderBriefHtml enforces strict CSP and escapes untrusted HTML/XSS payloads", () => {
  assert.equal(escapeHtml(`<script>"a"&'b'</script>`), "&lt;script&gt;&quot;a&quot;&amp;&#39;b&#39;&lt;/script&gt;");

  const snap = parseIdeSnapshot(
    JSON.stringify(
      sampleSnapshotObj({
        repo_name: `<img src=x onerror=alert(1)>`,
        modules: [
          {
            ...sampleSnapshotObj().modules[0],
            root_path: `src/<script>alert(2)</script>`,
            language: `rust"onmouseover=alert(3)`,
            files: [`src/<svg onload=alert(4)>.rs`],
          },
        ],
      }),
    ),
  );
  const brief = buildModuleBrief(snap.repo_name, {
    module: snap.modules[0],
    myScore: 0.35,
    expertThreshold: 0.6,
    fogLevel: "misty",
    criticality: 0.72,
    isCritical: true,
    experts: 1,
    minExperts: 2,
    coverageGap: 1,
    comprehensionDebt: 1.008,
    aiShare: 0.4,
  });

  const html = renderBriefHtml(brief);
  assert.ok(html.includes(`content="${BRIEF_CSP}"`));
  assert.ok(!html.includes("<script>alert(2)</script>"));
  assert.ok(!html.includes("<img src=x onerror=alert(1)>"));
  assert.ok(!html.includes("<svg onload=alert(4)>"));
  assert.ok(html.includes("src/&lt;script&gt;alert(2)&lt;/script&gt;"));
  assert.ok(html.includes("&lt;img src=x onerror=alert(1)&gt;"));
  assert.ok(html.includes("src/&lt;svg onload=alert(4)&gt;.rs"));
  assert.ok(html.includes("0.35 / 0.60"));
  assert.ok(html.includes("0.72"));
  assert.ok(html.includes("40.0%"));
  assert.ok(html.includes("1.01"));
  assert.ok(html.includes("1 expert short"));
  assert.ok(html.includes("fogline check"));
});

test("FoglineWasmEngine fails cleanly when package is absent and never forwards member signals", () => {
  const missing = path.join(extRoot, "wasm-pkg-does-not-exist", "fogline_wasm.js");
  assert.throws(() => FoglineWasmEngine.loadFromPath(missing), /npm run build:wasm/);

  let receivedEvaluateModuleInput = null;
  let receivedSizeBigInt = null;
  const stub = new FoglineWasmEngine({
    balancedScoringConfig: () => JSON.stringify(sampleScoringConfig()),
    memberScore: (_signalsJson, sizeLines, _configJson) => {
      receivedSizeBigInt = sizeLines;
      return 0.45;
    },
    evaluateModule: (inputJson, _configJson) => {
      receivedEvaluateModuleInput = JSON.parse(inputJson);
      return JSON.stringify({
        root_path: receivedEvaluateModuleInput.root_path,
        criticality: 0.56,
        is_critical: true,
        experts: 0,
        comprehension_debt: 1.568,
        member_scores: {},
      });
    },
    evaluateRepo: () => JSON.stringify({ modules: [], understanding_coverage: null, total_debt: 0 }),
  });

  const snap = parseIdeSnapshot(JSON.stringify(sampleSnapshotObj()));
  const result = stub.evaluateModule(snap.modules[0], snap.scoring_config);
  assert.equal(receivedSizeBigInt, 200n);
  assert.deepEqual(receivedEvaluateModuleInput.member_signals, []);
  assert.equal(result.myScore, 0.45);
  assert.equal(result.fogLevel, "misty");
  assert.equal(result.experts, 1);
  assert.equal(result.coverageGap, 1);
  // Formula 6 using aggregate experts (1 of 2 missing): 0.56 * 1 * (1 + 0.4) = 0.784
  assert.ok(Math.abs(result.comprehensionDebt - 0.784) < 1e-12);
});

test("FoglineWasmEngine matches golden fixtures when compiled wasm-pkg is present", (t) => {
  const pkgPath = defaultWasmPackagePath(extRoot);
  if (!fs.existsSync(pkgPath)) {
    t.skip("apps/vscode/wasm-pkg/fogline_wasm.js not built (install wasm-bindgen-cli and run `npm run build:wasm`)");
    return;
  }

  const engine = FoglineWasmEngine.loadFromPath(pkgPath);
  const cfg = engine.balancedScoringConfig();
  const goldenDir = path.join(repoRoot, "crates", "fogline-core", "tests", "golden");
  const golden = JSON.parse(fs.readFileSync(path.join(goldenDir, "fixtures_scores.json"), "utf8"));
  const suites = JSON.parse(fs.readFileSync(path.join(goldenDir, "fixtures_inputs.json"), "utf8"));

  for (const [key, inputs] of Object.entries(suites)) {
    const actual = engine.evaluateRepo(inputs, cfg);
    const expected = golden[key];
    assert.ok(Math.abs(actual.total_debt - expected.total_debt) <= 1e-12, `${key}.total_debt`);
  }

  const snap = parseIdeSnapshot(JSON.stringify(sampleSnapshotObj()));
  const evalResult = engine.evaluateModule(snap.modules[0], cfg);
  assert.ok(evalResult.myScore > 0 && evalResult.myScore < 1);
  assert.equal(evalResult.fogLevel, classifyFogLevel(evalResult.myScore, cfg.expert_threshold));
});
