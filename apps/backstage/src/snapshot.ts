import * as fs from "node:fs";
import type { AggregateModuleSummary, AggregateTeamHealth } from "./types.ts";

export const SUPPORTED_SNAPSHOT_SCHEMA_VERSION = 1;

function asRecord(value: unknown, label: string): Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    throw new Error(`Invalid payload: expected object for ${label}.`);
  }
  return value as Record<string, unknown>;
}

function asFiniteNumber(value: unknown, label: string): number {
  if (typeof value !== "number" || !Number.isFinite(value)) {
    throw new Error(`Invalid payload: expected finite number for ${label}.`);
  }
  return value;
}

function asNumericValue(value: unknown, label: string): number {
  if (typeof value === "number" && Number.isFinite(value)) {
    return value;
  }
  if (typeof value === "string" && value.trim() !== "") {
    const parsed = Number(value);
    if (Number.isFinite(parsed)) {
      return parsed;
    }
  }
  throw new Error(`Invalid payload: expected finite numeric value for ${label}.`);
}

function asString(value: unknown, label: string): string {
  if (typeof value !== "string") {
    throw new Error(`Invalid payload: expected string for ${label}.`);
  }
  return value;
}

function clamp01(n: number): number {
  return Math.min(1, Math.max(0, n));
}

/** Normalize a relative path to forward slashes without leading `./` or trailing `/`. */
export function normalizeRelPath(input: string): string {
  const slashes = input.replace(/\\/g, "/");
  const trimmed = slashes.replace(/^\.\/+/, "").replace(/\/+$/, "");
  return trimmed === "" ? "." : trimmed;
}

/**
 * Pure Formula 4 + Formula 6 helpers used when deriving aggregate criticality and debt
 * from `.fogline/ide-snapshot.json` without any hardcoded policy defaults.
 */
function computeCriticality(
  inputsRaw: unknown,
  weightsRaw: unknown,
  listedCritical: boolean,
  criticalThreshold: number,
  label: string,
): number {
  const inputs = asRecord(inputsRaw, `${label}.criticality_inputs`);
  const weights = asRecord(weightsRaw, "scoring_config.criticality_weights");
  const churn = Math.max(0, asFiniteNumber(inputs.churn, `${label}.criticality_inputs.churn`));
  const incidents = Math.max(
    0,
    asFiniteNumber(inputs.incidents, `${label}.criticality_inputs.incidents`),
  );
  const fanin = Math.max(0, asFiniteNumber(inputs.fanin, `${label}.criticality_inputs.fanin`));
  const boost = asFiniteNumber(inputs.override_boost, `${label}.criticality_inputs.override_boost`);

  const wChurn = asFiniteNumber(weights.churn, "scoring_config.criticality_weights.churn");
  const wInc = asFiniteNumber(weights.incidents, "scoring_config.criticality_weights.incidents");
  const wFanin = asFiniteNumber(weights.fanin, "scoring_config.criticality_weights.fanin");

  const raw = clamp01(wChurn * churn + wInc * incidents + wFanin * fanin + boost);
  return listedCritical ? Math.max(raw, criticalThreshold) : raw;
}

function computeComprehensionDebt(
  criticality: number,
  experts: number,
  minExperts: number,
  aiShare: number,
): number {
  const missing = Math.max(0, minExperts - experts);
  return clamp01(criticality) * missing * (1 + clamp01(aiShare));
}

/**
 * Load and validate strictly aggregate team health from `.fogline/ide-snapshot.json`.
 *
 * Explicitly strips `my_signals`, `member_scores`, `member_signals`, `best_score`,
 * emails, names, and every non-aggregate field at the parsing boundary.
 */
export function parseAggregateSnapshot(rawJson: string): AggregateTeamHealth {
  let parsed: unknown;
  try {
    parsed = JSON.parse(rawJson);
  } catch (err) {
    throw new Error(`Invalid snapshot JSON: ${(err as Error).message}`);
  }
  const obj = asRecord(parsed, "root");
  const version = asFiniteNumber(obj.schema_version, "schema_version");
  if (version !== SUPPORTED_SNAPSHOT_SCHEMA_VERSION) {
    throw new Error(
      `Unsupported IDE snapshot schema_version ${version}; expected ${SUPPORTED_SNAPSHOT_SCHEMA_VERSION}.`,
    );
  }

  const repoName = asString(obj.repo_name, "repo_name");
  const scoringConfig = asRecord(obj.scoring_config, "scoring_config");
  const defaultMinExperts = Math.max(
    1,
    Math.floor(asFiniteNumber(scoringConfig.min_experts, "scoring_config.min_experts")),
  );
  const criticalThreshold =
    scoringConfig.critical_threshold !== undefined
      ? asFiniteNumber(scoringConfig.critical_threshold, "scoring_config.critical_threshold")
      : 0.5;
  const critWeights = scoringConfig.criticality_weights;

  if (!Array.isArray(obj.modules)) {
    throw new Error("Invalid snapshot: expected array for modules.");
  }

  let totalLines = 0;
  let weightedAiLines = 0;
  const rawModules: Array<{
    rootPath: string;
    language: string;
    lineCount: number;
    aiShare: number;
    criticality: number;
    isCritical: boolean;
    experts: number;
    minExperts: number;
  }> = [];

  for (let idx = 0; idx < obj.modules.length; idx += 1) {
    const label = `modules[${idx}]`;
    const mod = asRecord(obj.modules[idx], label);
    const rootPath = normalizeRelPath(asString(mod.root_path, `${label}.root_path`));
    const language = typeof mod.language === "string" ? mod.language : "unknown";
    const lineCount = Math.max(0, Math.floor(asFiniteNumber(mod.line_count, `${label}.line_count`)));
    const aiShare = clamp01(asFiniteNumber(mod.ai_share, `${label}.ai_share`));
    const listedCritical = mod.listed_critical === true;
    const criticality = computeCriticality(
      mod.criticality_inputs,
      critWeights,
      listedCritical,
      criticalThreshold,
      label,
    );
    const isCritical = listedCritical || criticality >= criticalThreshold;
    const experts = Math.max(0, Math.floor(asFiniteNumber(mod.experts, `${label}.experts`)));
    const minExperts =
      mod.min_experts !== undefined
        ? Math.max(1, Math.floor(asFiniteNumber(mod.min_experts, `${label}.min_experts`)))
        : defaultMinExperts;

    totalLines += lineCount;
    weightedAiLines += aiShare * lineCount;

    // Intentionally construct a fresh allowlisted object; `my_signals`, `files`, and any
    // unexpected member fields are never copied.
    rawModules.push({
      rootPath,
      language,
      lineCount,
      aiShare,
      criticality,
      isCritical,
      experts,
      minExperts,
    });
  }

  const repoAiShare =
    totalLines > 0
      ? clamp01(weightedAiLines / totalLines)
      : rawModules.length > 0
        ? clamp01(rawModules.reduce((acc, m) => acc + m.aiShare, 0) / rawModules.length)
        : 0;

  const modules: AggregateModuleSummary[] = rawModules
    .map((m) => ({
      rootPath: m.rootPath,
      language: m.language,
      lineCount: m.lineCount,
      aiShare: m.aiShare,
      criticality: m.criticality,
      isCritical: m.isCritical,
      experts: m.experts,
      minExperts: m.minExperts,
      comprehensionDebt: computeComprehensionDebt(
        m.criticality,
        m.experts,
        m.minExperts,
        m.aiShare,
      ),
    }))
    .sort((a, b) => a.rootPath.localeCompare(b.rootPath));

  const generatedAtUnixSeconds =
    obj.generated_at !== undefined
      ? Math.floor(asFiniteNumber(obj.generated_at, "generated_at"))
      : undefined;

  return {
    source: "ide-snapshot",
    repoName,
    ...(generatedAtUnixSeconds !== undefined ? { generatedAtUnixSeconds } : {}),
    aiShare: repoAiShare,
    modules,
  };
}

/** Read and parse an aggregate-only IDE snapshot file from disk. Returns `null` when missing. */
export function loadAggregateSnapshotFile(filePath: string): AggregateTeamHealth | null {
  if (!fs.existsSync(filePath)) {
    return null;
  }
  return parseAggregateSnapshot(fs.readFileSync(filePath, "utf8"));
}

function readOtlpAttributes(rawAttrs: unknown): Map<string, string | number | boolean> {
  const map = new Map<string, string | number | boolean>();
  if (!Array.isArray(rawAttrs)) {
    return map;
  }
  for (const item of rawAttrs) {
    if (typeof item !== "object" || item === null) {
      continue;
    }
    const attr = item as Record<string, unknown>;
    if (typeof attr.key !== "string" || typeof attr.value !== "object" || attr.value === null) {
      continue;
    }
    const val = attr.value as Record<string, unknown>;
    if (typeof val.stringValue === "string") {
      map.set(attr.key, val.stringValue);
    } else if (typeof val.boolValue === "boolean") {
      map.set(attr.key, val.boolValue);
    } else if (val.intValue !== undefined) {
      map.set(attr.key, asNumericValue(val.intValue, `attr.${attr.key}`));
    } else if (val.doubleValue !== undefined) {
      map.set(attr.key, asNumericValue(val.doubleValue, `attr.${attr.key}`));
    }
  }
  return map;
}

function readDataPointValue(dp: Record<string, unknown>, metricName: string): number {
  if (dp.asDouble !== undefined) {
    return asNumericValue(dp.asDouble, `${metricName}.asDouble`);
  }
  if (dp.asInt !== undefined) {
    return asNumericValue(dp.asInt, `${metricName}.asInt`);
  }
  throw new Error(`Invalid OTLP dataPoint for ${metricName}: missing asDouble/asInt.`);
}

/**
 * Load and validate aggregate team health from a `fogline otel --out` OTLP/HTTP JSON payload
 * (`ExportMetricsServiceRequest`). Strictly allowlists known `fogline.repo.*` and
 * `fogline.module.*` metrics.
 */
export function parseOtlpMetricsPayload(rawJson: string): AggregateTeamHealth {
  let parsed: unknown;
  try {
    parsed = JSON.parse(rawJson);
  } catch (err) {
    throw new Error(`Invalid OTLP JSON: ${(err as Error).message}`);
  }
  const root = asRecord(parsed, "root");
  if (!Array.isArray(root.resourceMetrics) || root.resourceMetrics.length === 0) {
    throw new Error("Invalid OTLP JSON: expected non-empty resourceMetrics array.");
  }

  const rm = asRecord(root.resourceMetrics[0], "resourceMetrics[0]");
  const resource = rm.resource !== undefined ? asRecord(rm.resource, "resource") : {};
  const resAttrs = readOtlpAttributes(resource.attributes);
  const serviceName =
    typeof resAttrs.get("service.name") === "string"
      ? (resAttrs.get("service.name") as string)
      : undefined;
  const repoName =
    typeof resAttrs.get("fogline.repo.name") === "string"
      ? (resAttrs.get("fogline.repo.name") as string)
      : (serviceName ?? "repository");

  if (!Array.isArray(rm.scopeMetrics)) {
    throw new Error("Invalid OTLP JSON: expected scopeMetrics array.");
  }

  let repoAiShare = 0;
  let commitsTotal: number | undefined;
  let generatedAtUnixSeconds: number | undefined;
  const moduleMap = new Map<string, AggregateModuleSummary>();

  const ensureModule = (
    rawPath: string,
    attrs: Map<string, string | number | boolean>,
  ): AggregateModuleSummary => {
    const rootPath = normalizeRelPath(rawPath);
    const existing = moduleMap.get(rootPath);
    if (existing !== undefined) {
      return existing;
    }
    const created: AggregateModuleSummary = {
      rootPath,
      language:
        typeof attrs.get("fogline.module.language") === "string"
          ? (attrs.get("fogline.module.language") as string)
          : "unknown",
      lineCount: 0,
      aiShare: repoAiShare,
      criticality: 0,
      isCritical: attrs.get("fogline.module.critical") === true,
      experts: 0,
      minExperts: 1,
      comprehensionDebt: 0,
    };
    moduleMap.set(rootPath, created);
    return created;
  };

  for (const smRaw of rm.scopeMetrics) {
    const sm = asRecord(smRaw, "scopeMetrics[]");
    if (!Array.isArray(sm.metrics)) {
      continue;
    }
    for (const metricRaw of sm.metrics) {
      const metric = asRecord(metricRaw, "metrics[]");
      const name = typeof metric.name === "string" ? metric.name : "";
      if (typeof metric.gauge !== "object" || metric.gauge === null) {
        continue;
      }
      const gauge = metric.gauge as Record<string, unknown>;
      if (!Array.isArray(gauge.dataPoints)) {
        continue;
      }

      for (const dpRaw of gauge.dataPoints) {
        const dp = asRecord(dpRaw, `metrics[${name}].gauge.dataPoints[]`);
        if (generatedAtUnixSeconds === undefined && typeof dp.timeUnixNano === "string") {
          const nanos = Number(dp.timeUnixNano);
          if (Number.isFinite(nanos) && nanos >= 0) {
            generatedAtUnixSeconds = Math.floor(nanos / 1_000_000_000);
          }
        }
        const value = readDataPointValue(dp, name);
        const attrs = readOtlpAttributes(dp.attributes);

        if (name === "fogline.repo.ai_share") {
          repoAiShare = clamp01(value);
          continue;
        }
        if (name === "fogline.repo.commits_total") {
          commitsTotal = Math.max(0, Math.floor(value));
          continue;
        }

        const modPath = attrs.get("fogline.module.path");
        if (typeof modPath !== "string") {
          continue;
        }
        const mod = ensureModule(modPath, attrs);
        if (typeof attrs.get("fogline.module.language") === "string") {
          mod.language = attrs.get("fogline.module.language") as string;
        }
        if (typeof attrs.get("fogline.module.critical") === "boolean") {
          mod.isCritical = attrs.get("fogline.module.critical") as boolean;
        }
        switch (name) {
          case "fogline.module.criticality":
            mod.criticality = clamp01(value);
            break;
          case "fogline.module.experts":
            mod.experts = Math.max(0, Math.floor(value));
            break;
          case "fogline.module.min_experts":
            mod.minExperts = Math.max(1, Math.floor(value));
            break;
          case "fogline.module.comprehension_debt":
            mod.comprehensionDebt = Math.max(0, value);
            break;
          case "fogline.module.line_count":
            mod.lineCount = Math.max(0, Math.floor(value));
            break;
          default:
            break;
        }
      }
    }
  }

  const modules = [...moduleMap.values()]
    .map((m) => ({ ...m, aiShare: repoAiShare }))
    .sort((a, b) => a.rootPath.localeCompare(b.rootPath));

  return {
    source: "otlp-metrics",
    repoName,
    ...(serviceName !== undefined ? { serviceName } : {}),
    ...(generatedAtUnixSeconds !== undefined ? { generatedAtUnixSeconds } : {}),
    aiShare: repoAiShare,
    ...(commitsTotal !== undefined ? { commitsTotal } : {}),
    modules,
  };
}

/** Read and parse an aggregate-only OTLP JSON file from disk. Returns `null` when missing. */
export function loadOtlpMetricsFile(filePath: string): AggregateTeamHealth | null {
  if (!fs.existsSync(filePath)) {
    return null;
  }
  return parseOtlpMetricsPayload(fs.readFileSync(filePath, "utf8"));
}
