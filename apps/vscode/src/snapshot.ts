import * as fs from "node:fs";
import * as path from "node:path";
import type {
  CriticalityInputs,
  IdeModuleSnapshot,
  IdeSnapshot,
  ScoringConfig,
  Signal,
} from "./types";

export const SUPPORTED_SNAPSHOT_SCHEMA_VERSION = 1;

function asRecord(value: unknown, label: string): Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    throw new Error(`Invalid snapshot: expected object for ${label}.`);
  }
  return value as Record<string, unknown>;
}

function asFiniteNumber(value: unknown, label: string): number {
  if (typeof value !== "number" || !Number.isFinite(value)) {
    throw new Error(`Invalid snapshot: expected finite number for ${label}.`);
  }
  return value;
}

function asString(value: unknown, label: string): string {
  if (typeof value !== "string") {
    throw new Error(`Invalid snapshot: expected string for ${label}.`);
  }
  return value;
}

function asBoolean(value: unknown, label: string): boolean {
  if (typeof value !== "boolean") {
    throw new Error(`Invalid snapshot: expected boolean for ${label}.`);
  }
  return value;
}

function clamp01(n: number): number {
  return Math.min(1, Math.max(0, n));
}

function parseCriticalityInputs(raw: unknown, label: string): CriticalityInputs {
  const obj = asRecord(raw, label);
  return {
    churn: asFiniteNumber(obj.churn, `${label}.churn`),
    incidents: asFiniteNumber(obj.incidents, `${label}.incidents`),
    fanin: asFiniteNumber(obj.fanin, `${label}.fanin`),
    override_boost: asFiniteNumber(obj.override_boost, `${label}.override_boost`),
  };
}

function parseScoringConfig(raw: unknown): ScoringConfig {
  const obj = asRecord(raw, "scoring_config");
  const weightsObj = asRecord(obj.weights, "scoring_config.weights");
  const weights: Record<string, number> = {};
  for (const [k, v] of Object.entries(weightsObj)) {
    weights[k] = asFiniteNumber(v, `scoring_config.weights.${k}`);
  }
  const critWeights = asRecord(obj.criticality_weights, "scoring_config.criticality_weights");
  const criticalPathsRaw = Array.isArray(obj.critical_paths) ? obj.critical_paths : [];
  const critical_paths = criticalPathsRaw.map((p, idx) =>
    asString(p, `scoring_config.critical_paths[${idx}]`),
  );

  const config: ScoringConfig = {
    half_life_days: asFiniteNumber(obj.half_life_days, "scoring_config.half_life_days"),
    tau: asFiniteNumber(obj.tau, "scoring_config.tau"),
    expert_threshold: asFiniteNumber(obj.expert_threshold, "scoring_config.expert_threshold"),
    min_experts: Math.max(1, Math.floor(asFiniteNumber(obj.min_experts, "scoring_config.min_experts"))),
    critical_paths,
    weights,
    criticality_weights: {
      churn: asFiniteNumber(critWeights.churn, "scoring_config.criticality_weights.churn"),
      incidents: asFiniteNumber(
        critWeights.incidents,
        "scoring_config.criticality_weights.incidents",
      ),
      fanin: asFiniteNumber(critWeights.fanin, "scoring_config.criticality_weights.fanin"),
    },
  };

  if (obj.critical_threshold !== undefined) {
    config.critical_threshold = asFiniteNumber(
      obj.critical_threshold,
      "scoring_config.critical_threshold",
    );
  }
  return config;
}

function parseSignal(raw: unknown, label: string): Signal {
  const obj = asRecord(raw, label);
  return {
    kind: asString(obj.kind, `${label}.kind`),
    quality: clamp01(asFiniteNumber(obj.quality, `${label}.quality`)),
    age_days: Math.max(0, asFiniteNumber(obj.age_days, `${label}.age_days`)),
    lines_changed_since: Math.max(
      0,
      Math.floor(asFiniteNumber(obj.lines_changed_since, `${label}.lines_changed_since`)),
    ),
  };
}

function parseModule(raw: unknown, idx: number, fallbackConfig: ScoringConfig): IdeModuleSnapshot {
  const label = `modules[${idx}]`;
  const obj = asRecord(raw, label);
  if (!Array.isArray(obj.files)) {
    throw new Error(`Invalid snapshot: expected array for ${label}.files.`);
  }
  if (!Array.isArray(obj.my_signals)) {
    throw new Error(`Invalid snapshot: expected array for ${label}.my_signals.`);
  }

  // Strictly allow-list only aggregate metadata and the local user's own signals so any
  // unexpected teammate fields are dropped immediately at the boundary.
  return {
    root_path: normalizeRelPath(asString(obj.root_path, `${label}.root_path`)),
    language: typeof obj.language === "string" ? obj.language : "unknown",
    files: obj.files.map((f, fi) => normalizeRelPath(asString(f, `${label}.files[${fi}]`))),
    line_count: Math.max(0, Math.floor(asFiniteNumber(obj.line_count, `${label}.line_count`))),
    ai_share: clamp01(asFiniteNumber(obj.ai_share, `${label}.ai_share`)),
    fan_in: Math.max(0, Math.floor(asFiniteNumber(obj.fan_in, `${label}.fan_in`))),
    criticality_inputs: parseCriticalityInputs(
      obj.criticality_inputs,
      `${label}.criticality_inputs`,
    ),
    listed_critical: asBoolean(obj.listed_critical, `${label}.listed_critical`),
    experts: Math.max(0, Math.floor(asFiniteNumber(obj.experts, `${label}.experts`))),
    min_experts:
      obj.min_experts !== undefined
        ? Math.max(1, Math.floor(asFiniteNumber(obj.min_experts, `${label}.min_experts`)))
        : fallbackConfig.min_experts,
    expert_threshold:
      obj.expert_threshold !== undefined
        ? asFiniteNumber(obj.expert_threshold, `${label}.expert_threshold`)
        : fallbackConfig.expert_threshold,
    my_signals: obj.my_signals.map((s, si) => parseSignal(s, `${label}.my_signals[${si}]`)),
  };
}

/**
 * Parse and validate an offline `.fogline/ide-snapshot.json` document.
 * Drops any unexpected properties (such as teammate emails, names, signals, or scores).
 */
export function parseIdeSnapshot(rawJson: string): IdeSnapshot {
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
  const scoring_config = parseScoringConfig(obj.scoring_config);
  if (!Array.isArray(obj.modules)) {
    throw new Error("Invalid snapshot: expected array for modules.");
  }

  return {
    schema_version: version,
    generated_at:
      obj.generated_at !== undefined
        ? Math.floor(asFiniteNumber(obj.generated_at, "generated_at"))
        : 0,
    repo_name: asString(obj.repo_name, "repo_name"),
    scoring_config,
    modules: obj.modules.map((m, idx) => parseModule(m, idx, scoring_config)),
  };
}

/** Read and parse an offline snapshot from disk. Returns `null` when missing. */
export function loadIdeSnapshotFile(filePath: string): IdeSnapshot | null {
  if (!fs.existsSync(filePath)) {
    return null;
  }
  const raw = fs.readFileSync(filePath, "utf8");
  return parseIdeSnapshot(raw);
}

/** Normalize a relative path to forward slashes without leading `./` or trailing `/`. */
export function normalizeRelPath(input: string): string {
  const slashes = input.replace(/\\/g, "/");
  const trimmed = slashes.replace(/^\.\/+/, "").replace(/\/+$/, "");
  return trimmed === "" ? "." : trimmed;
}

/**
 * Convert an absolute file path inside `workspaceRoot` to a normalized repo-relative path.
 * Returns `null` if the file lies outside `workspaceRoot`.
 */
export function toWorkspaceRelativePath(workspaceRoot: string, filePath: string): string | null {
  const rel = path.relative(workspaceRoot, filePath);
  if (rel === "" || rel.startsWith("..") || path.isAbsolute(rel)) {
    return null;
  }
  return normalizeRelPath(rel);
}

/**
 * Map a repository-relative file path to its owning module:
 * 1. Exact membership in `module.files`.
 * 2. Longest matching `module.root_path` on a segment boundary (`"."` is lowest priority).
 */
export function resolveModuleForFile(
  snapshot: IdeSnapshot,
  relativeFilePath: string,
): IdeModuleSnapshot | null {
  const target = normalizeRelPath(relativeFilePath);
  if (target === "." || target.startsWith("../")) {
    return null;
  }

  for (const mod of snapshot.modules) {
    if (mod.files.some((f) => normalizeRelPath(f) === target)) {
      return mod;
    }
  }

  let best: IdeModuleSnapshot | null = null;
  let bestLen = -1;
  for (const mod of snapshot.modules) {
    const root = normalizeRelPath(mod.root_path);
    const isMatch =
      root === "." || target === root || target.startsWith(`${root}/`);
    if (!isMatch) {
      continue;
    }
    const rank = root === "." ? 0 : root.length;
    if (rank > bestLen) {
      bestLen = rank;
      best = mod;
    }
  }
  return best;
}
