import assert from "node:assert/strict";
import test from "node:test";

import {
  DEFAULT_SNAPSHOT_PATH,
  EntityFoglineCard,
  FOGLINE_ANNOTATION_MODULE,
  FOGLINE_ANNOTATION_OTLP_SERVICE,
  FOGLINE_ANNOTATION_REPO,
  FOGLINE_ANNOTATION_SNAPSHOT_PATH,
  buildEntityFoglineCardModel,
  escapeHtml,
  foglinePlugin,
  getFoglineEntityConfig,
  isFoglineAvailable,
  parseAggregateSnapshot,
  parseOtlpMetricsPayload,
  renderFoglineCardHtml,
} from "../src/index.ts";

function sampleDirtySnapshot() {
  return {
    schema_version: 1,
    generated_at: 1765000000,
    repo_name: "acme-payments",
    teammate_emails: ["alice.secret@example.com", "bob.secret@example.com"],
    scoring_config: {
      half_life_days: 90,
      tau: 2.0,
      expert_threshold: 0.6,
      min_experts: 2,
      critical_threshold: 0.5,
      critical_paths: ["src/payments/**"],
      weights: { authored_human: 1.0, explain_back: 0.9 },
      criticality_weights: { churn: 0.4, incidents: 0.4, fanin: 0.2 },
    },
    modules: [
      {
        root_path: "src/payments",
        language: "rust",
        files: ["src/payments/charge.rs"],
        line_count: 400,
        ai_share: 0.5,
        fan_in: 4,
        criticality_inputs: { churn: 0.9, incidents: 0.8, fanin: 0.6, override_boost: 0.0 },
        listed_critical: true,
        experts: 1,
        min_experts: 2,
        expert_threshold: 0.6,
        best_score: 0.95,
        member_scores: { "alice.secret@example.com": 0.95, "bob.secret@example.com": 0.12 },
        my_signals: [
          { kind: "explain_back", quality: 1.0, age_days: 2, lines_changed_since: 0 },
        ],
        snippet: "fn charge_secret_card() {}",
      },
      {
        root_path: "src/payments/ledger",
        language: "rust",
        files: ["src/payments/ledger/mod.rs"],
        line_count: 200,
        ai_share: 0.2,
        fan_in: 1,
        criticality_inputs: { churn: 0.5, incidents: 0.5, fanin: 0.5, override_boost: 0.0 },
        listed_critical: true,
        experts: 2,
        min_experts: 2,
        expert_threshold: 0.6,
        my_signals: [],
      },
      {
        root_path: "src/payments-ui",
        language: "typescript",
        files: ["src/payments-ui/index.ts"],
        line_count: 100,
        ai_share: 0.8,
        fan_in: 0,
        criticality_inputs: { churn: 0.9, incidents: 0.0, fanin: 0.5, override_boost: 0.0 },
        listed_critical: false,
        experts: 0,
        min_experts: 2,
        expert_threshold: 0.6,
        my_signals: [],
      },
    ],
  };
}

function sampleOtlpPayload() {
  return {
    resourceMetrics: [
      {
        resource: {
          attributes: [
            { key: "service.name", value: { stringValue: "payments-svc" } },
            { key: "fogline.repo.name", value: { stringValue: "acme-payments" } },
            { key: "fogline.privacy.aggregate_only", value: { boolValue: true } },
          ],
        },
        scopeMetrics: [
          {
            scope: { name: "fogline", version: "0.1.0" },
            metrics: [
              {
                name: "fogline.repo.ai_share",
                gauge: { dataPoints: [{ timeUnixNano: "1765000000000000000", asDouble: 0.4 }] },
              },
              {
                name: "fogline.repo.commits_total",
                gauge: { dataPoints: [{ timeUnixNano: "1765000000000000000", asInt: "23" }] },
              },
              {
                name: "fogline.module.criticality",
                gauge: {
                  dataPoints: [
                    {
                      timeUnixNano: "1765000000000000000",
                      asDouble: 0.8,
                      attributes: [
                        { key: "fogline.module.path", value: { stringValue: "src/payments" } },
                        { key: "fogline.module.language", value: { stringValue: "rust" } },
                        { key: "fogline.module.critical", value: { boolValue: true } },
                      ],
                    },
                    {
                      timeUnixNano: "1765000000000000000",
                      asDouble: 0.5,
                      attributes: [
                        { key: "fogline.module.path", value: { stringValue: "src/auth" } },
                        { key: "fogline.module.language", value: { stringValue: "rust" } },
                        { key: "fogline.module.critical", value: { boolValue: true } },
                      ],
                    },
                  ],
                },
              },
              {
                name: "fogline.module.experts",
                gauge: {
                  dataPoints: [
                    {
                      timeUnixNano: "1765000000000000000",
                      asInt: "1",
                      attributes: [
                        { key: "fogline.module.path", value: { stringValue: "src/payments" } },
                        { key: "fogline.module.language", value: { stringValue: "rust" } },
                        { key: "fogline.module.critical", value: { boolValue: true } },
                      ],
                    },
                    {
                      timeUnixNano: "1765000000000000000",
                      asInt: "2",
                      attributes: [
                        { key: "fogline.module.path", value: { stringValue: "src/auth" } },
                        { key: "fogline.module.language", value: { stringValue: "rust" } },
                        { key: "fogline.module.critical", value: { boolValue: true } },
                      ],
                    },
                  ],
                },
              },
              {
                name: "fogline.module.min_experts",
                gauge: {
                  dataPoints: [
                    {
                      timeUnixNano: "1765000000000000000",
                      asInt: "2",
                      attributes: [
                        { key: "fogline.module.path", value: { stringValue: "src/payments" } },
                      ],
                    },
                    {
                      timeUnixNano: "1765000000000000000",
                      asInt: "2",
                      attributes: [
                        { key: "fogline.module.path", value: { stringValue: "src/auth" } },
                      ],
                    },
                  ],
                },
              },
              {
                name: "fogline.module.comprehension_debt",
                gauge: {
                  dataPoints: [
                    {
                      timeUnixNano: "1765000000000000000",
                      asDouble: 1.12,
                      attributes: [
                        { key: "fogline.module.path", value: { stringValue: "src/payments" } },
                      ],
                    },
                    {
                      timeUnixNano: "1765000000000000000",
                      asDouble: 0.0,
                      attributes: [
                        { key: "fogline.module.path", value: { stringValue: "src/auth" } },
                      ],
                    },
                  ],
                },
              },
              {
                name: "fogline.module.line_count",
                gauge: {
                  dataPoints: [
                    {
                      timeUnixNano: "1765000000000000000",
                      asInt: "400",
                      attributes: [
                        { key: "fogline.module.path", value: { stringValue: "src/payments" } },
                      ],
                    },
                    {
                      timeUnixNano: "1765000000000000000",
                      asInt: "250",
                      attributes: [
                        { key: "fogline.module.path", value: { stringValue: "src/auth" } },
                      ],
                    },
                  ],
                },
              },
            ],
          },
        ],
      },
    ],
  };
}

test("plugin metadata, annotation detection, and config parsing work", () => {
  assert.equal(foglinePlugin.id, "fogline");
  assert.equal(foglinePlugin.aggregateOnly, true);
  assert.equal(EntityFoglineCard.name, "EntityFoglineCard");

  const bare = { metadata: { name: "bare-svc" } };
  assert.equal(isFoglineAvailable(bare), false);
  assert.equal(getFoglineEntityConfig(bare).snapshotPath, DEFAULT_SNAPSHOT_PATH);

  const annotated = {
    metadata: {
      name: "payments-svc",
      annotations: {
        [FOGLINE_ANNOTATION_REPO]: " acme/payments ",
        [FOGLINE_ANNOTATION_MODULE]: "./src/payments/",
        [FOGLINE_ANNOTATION_SNAPSHOT_PATH]: "custom/snapshot.json",
        [FOGLINE_ANNOTATION_OTLP_SERVICE]: "payments-api",
      },
    },
  };
  assert.equal(isFoglineAvailable(annotated), true);
  assert.deepEqual(getFoglineEntityConfig(annotated), {
    entityName: "payments-svc",
    repo: "acme/payments",
    moduleFilter: "src/payments",
    snapshotPath: "custom/snapshot.json",
    otlpService: "payments-api",
  });
});

test("parseAggregateSnapshot strips my_signals and all injected member fields", () => {
  const health = parseAggregateSnapshot(JSON.stringify(sampleDirtySnapshot()));
  const serialized = JSON.stringify(health);

  assert.equal(health.source, "ide-snapshot");
  assert.equal(health.repoName, "acme-payments");
  assert.equal(health.modules.length, 3);

  for (const forbidden of [
    "my_signals",
    "explain_back",
    "member_scores",
    "best_score",
    "alice.secret@example.com",
    "bob.secret@example.com",
    "0.95",
    "0.12",
    "charge_secret_card",
  ]) {
    assert.ok(!serialized.includes(forbidden), `aggregate snapshot leaked ${forbidden}`);
  }

  assert.throws(
    () => parseAggregateSnapshot(JSON.stringify({ ...sampleDirtySnapshot(), schema_version: 2 })),
    /Unsupported IDE snapshot schema_version/,
  );
});

test("parseOtlpMetricsPayload round-trips fogline otel JSON accurately", () => {
  const health = parseOtlpMetricsPayload(JSON.stringify(sampleOtlpPayload()));
  assert.equal(health.source, "otlp-metrics");
  assert.equal(health.repoName, "acme-payments");
  assert.equal(health.serviceName, "payments-svc");
  assert.equal(health.aiShare, 0.4);
  assert.equal(health.commitsTotal, 23);
  assert.equal(health.generatedAtUnixSeconds, 1765000000);
  assert.equal(health.modules.length, 2);

  const entity = {
    metadata: { name: "payments", annotations: { [FOGLINE_ANNOTATION_REPO]: "acme/payments" } },
  };
  const model = buildEntityFoglineCardModel(entity, health);
  assert.equal(model.totalModules, 2);
  assert.equal(model.criticalModules, 2);
  assert.equal(model.coveredCriticalModules, 1);
  assert.equal(model.uncoveredCriticalModules, 1);
  assert.equal(model.understandingCoveragePct, 50);
  assert.equal(model.aiSharePct, 40);
  assert.ok(Math.abs(model.totalDebt - 1.12) < 1e-12);
  assert.equal(model.uncoveredModules[0].rootPath, "src/payments");
});

test("entity module filtering uses segment boundaries and ranks uncovered critical modules", () => {
  const health = parseAggregateSnapshot(JSON.stringify(sampleDirtySnapshot()));
  const entity = {
    metadata: {
      name: "payments-core",
      annotations: {
        [FOGLINE_ANNOTATION_REPO]: "acme/payments",
        [FOGLINE_ANNOTATION_MODULE]: "src/payments",
      },
    },
  };
  const model = buildEntityFoglineCardModel(entity, health);

  // Includes src/payments and src/payments/ledger, excludes src/payments-ui
  assert.equal(model.totalModules, 2);
  assert.equal(model.criticalModules, 2);
  assert.equal(model.coveredCriticalModules, 1);
  assert.equal(model.uncoveredCriticalModules, 1);
  assert.equal(model.understandingCoveragePct, 50);
  // Weighted AI share: (0.5*400 + 0.2*200) / 600 = 0.4 -> 40%
  assert.ok(Math.abs(model.aiSharePct - 40) < 1e-9);
  assert.equal(model.uncoveredModules.length, 1);
  assert.equal(model.uncoveredModules[0].rootPath, "src/payments");
  // Criticality: 0.4*0.9 + 0.4*0.8 + 0.2*0.6 = 0.80; debt: 0.80 * (2 - 1) * (1 + 0.5) = 1.20
  assert.ok(Math.abs(model.uncoveredModules[0].criticality - 0.8) < 1e-12);
  assert.ok(Math.abs(model.totalDebt - 1.2) < 1e-12);
});

test("renderFoglineCardHtml escapes XSS payloads and keeps privacy notice without PII", () => {
  assert.equal(escapeHtml(`<script>"&'</script>`), "&lt;script&gt;&quot;&amp;&#39;&lt;/script&gt;");

  const dirty = sampleDirtySnapshot();
  dirty.repo_name = `<img src=x onerror=alert(1)>`;
  dirty.modules[0].root_path = `src/<script>alert(2)</script>`;
  dirty.modules[0].language = `rust"onload=alert(3)`;

  const health = parseAggregateSnapshot(JSON.stringify(dirty));
  const entity = {
    metadata: {
      name: `<svg onload=alert(4)>`,
      annotations: {
        [FOGLINE_ANNOTATION_REPO]: `<a href="javascript:alert(5)">repo</a>`,
      },
    },
  };
  const html = EntityFoglineCard.renderHtml(entity, health);

  assert.ok(!html.includes("<script>alert(2)</script>"));
  assert.ok(!html.includes("<img src=x onerror=alert(1)>"));
  assert.ok(!html.includes("<svg onload=alert(4)>"));
  assert.ok(!html.includes('<a href="javascript:alert(5)">'));
  assert.ok(html.includes("&lt;script&gt;alert(2)&lt;/script&gt;"));
  assert.ok(html.includes("&lt;svg onload=alert(4)&gt;"));
  assert.ok(html.includes("Aggregate-only team metrics."));

  for (const forbidden of [
    "alice.secret@example.com",
    "bob.secret@example.com",
    "0.95",
    "0.12",
    "best_score",
    "charge_secret_card",
    "my_signals",
  ]) {
    assert.ok(!html.includes(forbidden), `card HTML leaked ${forbidden}`);
  }
});
