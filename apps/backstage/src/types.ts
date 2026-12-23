export const FOGLINE_ANNOTATION_REPO = "fogline.io/repo";
export const FOGLINE_ANNOTATION_MODULE = "fogline.io/module";
export const FOGLINE_ANNOTATION_SNAPSHOT_PATH = "fogline.io/snapshot-path";
export const FOGLINE_ANNOTATION_OTLP_SERVICE = "fogline.io/otlp-service";

export const DEFAULT_SNAPSHOT_PATH = ".fogline/ide-snapshot.json";

/** Minimal Backstage catalog Entity shape needed by this plugin. */
export interface BackstageEntity {
  apiVersion?: string;
  kind?: string;
  metadata: {
    name: string;
    namespace?: string;
    annotations?: Record<string, string | undefined>;
  };
}

/** Validated Fogline annotations extracted from a Backstage entity. */
export interface FoglineEntityConfig {
  entityName: string;
  repo?: string;
  moduleFilter?: string;
  snapshotPath: string;
  otlpService?: string;
}

/**
 * Strictly aggregate-only per-module summary.
 * Never includes member IDs, names, emails, individual scores, `best_score`,
 * `my_signals`, self-check answers, or source code snippets.
 */
export interface AggregateModuleSummary {
  rootPath: string;
  language: string;
  lineCount: number;
  aiShare: number;
  criticality: number;
  isCritical: boolean;
  experts: number;
  minExperts: number;
  comprehensionDebt: number;
}

/** Strictly aggregate-only repository health source loaded from a snapshot or OTLP payload. */
export interface AggregateTeamHealth {
  source: "ide-snapshot" | "otlp-metrics";
  repoName: string;
  serviceName?: string;
  generatedAtUnixSeconds?: number;
  aiShare: number;
  commitsTotal?: number;
  modules: AggregateModuleSummary[];
}

/** View model for the Backstage entity card (aggregate-only). */
export interface FoglineEntityCardModel {
  entityName: string;
  repoLabel: string;
  source: "ide-snapshot" | "otlp-metrics";
  moduleFilter?: string;
  totalModules: number;
  criticalModules: number;
  coveredCriticalModules: number;
  uncoveredCriticalModules: number;
  /** Percentage `0..=100`, or `null` when `criticalModules === 0`. */
  understandingCoveragePct: number | null;
  /** Percentage `0..=100`. */
  aiSharePct: number;
  totalDebt: number;
  commitsTotal?: number;
  /** Critical modules below `minExperts`, ranked by comprehension debt descending. */
  uncoveredModules: AggregateModuleSummary[];
  privacyNotice: string;
}
