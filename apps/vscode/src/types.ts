export interface CriticalityInputs {
  churn: number;
  incidents: number;
  fanin: number;
  override_boost: number;
}

export interface CriticalityWeights {
  churn: number;
  incidents: number;
  fanin: number;
}

export interface ScoringConfig {
  half_life_days: number;
  tau: number;
  expert_threshold: number;
  min_experts: number;
  critical_threshold?: number;
  critical_paths: string[];
  weights: Record<string, number>;
  criticality_weights: CriticalityWeights;
}

export interface Signal {
  kind: string;
  quality: number;
  age_days: number;
  lines_changed_since: number;
}

export interface IdeModuleSnapshot {
  root_path: string;
  language: string;
  files: string[];
  line_count: number;
  ai_share: number;
  fan_in: number;
  criticality_inputs: CriticalityInputs;
  listed_critical: boolean;
  experts: number;
  min_experts: number;
  expert_threshold: number;
  /** Only the local `git config user.email`'s own signals. Never teammates'. */
  my_signals: Signal[];
}

export interface IdeSnapshot {
  schema_version: number;
  generated_at: number;
  repo_name: string;
  scoring_config: ScoringConfig;
  modules: IdeModuleSnapshot[];
}

export type FogLevel = "clear" | "misty" | "fog";

export interface WasmModuleApi {
  evaluateRepo(inputsJson: string, configJson: string): string;
  evaluateModule(inputJson: string, configJson: string): string;
  memberScore(signalsJson: string, moduleSizeLines: bigint, configJson: string): number;
  balancedScoringConfig(): string;
}

export interface ModuleScoreReport {
  root_path: string;
  criticality: number;
  is_critical: boolean;
  experts: number;
  comprehension_debt: number;
  member_scores: Record<string, number>;
}

export interface RepoScoreReport {
  modules: ModuleScoreReport[];
  understanding_coverage: number | null;
  total_debt: number;
}

export interface ModuleEvaluation {
  module: IdeModuleSnapshot;
  myScore: number;
  expertThreshold: number;
  fogLevel: FogLevel;
  criticality: number;
  isCritical: boolean;
  experts: number;
  minExperts: number;
  coverageGap: number;
  comprehensionDebt: number;
  aiShare: number;
}

export interface ModuleBrief {
  repoName: string;
  rootPath: string;
  language: string;
  files: string[];
  lineCount: number;
  fanIn: number;
  myScore: number;
  expertThreshold: number;
  fogLevel: FogLevel;
  criticality: number;
  isCritical: boolean;
  aiShare: number;
  experts: number;
  minExperts: number;
  coverageGap: number;
  comprehensionDebt: number;
  mySignalCount: number;
  checkCommand: string;
}
