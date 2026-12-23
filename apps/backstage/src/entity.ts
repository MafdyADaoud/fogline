import { normalizeRelPath } from "./snapshot.ts";
import {
  DEFAULT_SNAPSHOT_PATH,
  FOGLINE_ANNOTATION_MODULE,
  FOGLINE_ANNOTATION_OTLP_SERVICE,
  FOGLINE_ANNOTATION_REPO,
  FOGLINE_ANNOTATION_SNAPSHOT_PATH,
  type AggregateModuleSummary,
  type AggregateTeamHealth,
  type BackstageEntity,
  type FoglineEntityCardModel,
  type FoglineEntityConfig,
} from "./types.ts";

export const AGGREGATE_PRIVACY_NOTICE =
  "Aggregate-only team metrics. No member names, emails, individual comprehension scores, peak per-module scores, self-check answers, or source snippets.";

function trimmedAnnotation(entity: BackstageEntity, key: string): string | undefined {
  const raw = entity.metadata.annotations?.[key];
  if (typeof raw !== "string") {
    return undefined;
  }
  const trimmed = raw.trim();
  return trimmed === "" ? undefined : trimmed;
}

/** Return true when the Backstage entity declares any Fogline annotation. */
export function isFoglineAvailable(entity: BackstageEntity): boolean {
  return (
    trimmedAnnotation(entity, FOGLINE_ANNOTATION_REPO) !== undefined ||
    trimmedAnnotation(entity, FOGLINE_ANNOTATION_MODULE) !== undefined ||
    trimmedAnnotation(entity, FOGLINE_ANNOTATION_SNAPSHOT_PATH) !== undefined ||
    trimmedAnnotation(entity, FOGLINE_ANNOTATION_OTLP_SERVICE) !== undefined
  );
}

/** Extract normalized Fogline configuration from Backstage entity annotations. */
export function getFoglineEntityConfig(entity: BackstageEntity): FoglineEntityConfig {
  const repo = trimmedAnnotation(entity, FOGLINE_ANNOTATION_REPO);
  const rawModule = trimmedAnnotation(entity, FOGLINE_ANNOTATION_MODULE);
  const moduleFilter = rawModule !== undefined ? normalizeRelPath(rawModule) : undefined;
  const snapshotPath =
    trimmedAnnotation(entity, FOGLINE_ANNOTATION_SNAPSHOT_PATH) ?? DEFAULT_SNAPSHOT_PATH;
  const otlpService = trimmedAnnotation(entity, FOGLINE_ANNOTATION_OTLP_SERVICE);

  return {
    entityName: entity.metadata.name,
    ...(repo !== undefined ? { repo } : {}),
    ...(moduleFilter !== undefined ? { moduleFilter } : {}),
    snapshotPath,
    ...(otlpService !== undefined ? { otlpService } : {}),
  };
}

function matchesModuleFilter(modulePath: string, filter: string): boolean {
  const normMod = normalizeRelPath(modulePath);
  const normFilter = normalizeRelPath(filter);
  if (normFilter === ".") {
    return true;
  }
  return normMod === normFilter || normMod.startsWith(`${normFilter}/`);
}

/**
 * Build an aggregate-only card view model for a Backstage entity from either an IDE snapshot
 * or an OTLP metrics payload. Optionally narrows modules to `fogline.io/module` on segment
 * boundaries.
 */
export function buildEntityFoglineCardModel(
  entity: BackstageEntity,
  source: AggregateTeamHealth,
): FoglineEntityCardModel {
  const cfg = getFoglineEntityConfig(entity);
  const scopedModules: AggregateModuleSummary[] =
    cfg.moduleFilter !== undefined
      ? source.modules.filter((m) => matchesModuleFilter(m.rootPath, cfg.moduleFilter!))
      : source.modules;

  const critical = scopedModules.filter((m) => m.isCritical);
  const covered = critical.filter((m) => m.experts >= m.minExperts);
  const uncovered = critical
    .filter((m) => m.experts < m.minExperts)
    .sort(
      (a, b) =>
        b.comprehensionDebt - a.comprehensionDebt ||
        b.criticality - a.criticality ||
        a.rootPath.localeCompare(b.rootPath),
    );

  const understandingCoveragePct =
    critical.length === 0 ? null : (covered.length / critical.length) * 100;

  let aiShare = source.aiShare;
  if (cfg.moduleFilter !== undefined && scopedModules.length > 0) {
    const totalLines = scopedModules.reduce((acc, m) => acc + m.lineCount, 0);
    aiShare =
      totalLines > 0
        ? scopedModules.reduce((acc, m) => acc + m.aiShare * m.lineCount, 0) / totalLines
        : scopedModules.reduce((acc, m) => acc + m.aiShare, 0) / scopedModules.length;
  }

  const totalDebt = scopedModules.reduce((acc, m) => acc + m.comprehensionDebt, 0);

  return {
    entityName: cfg.entityName,
    repoLabel: cfg.repo ?? source.repoName,
    source: source.source,
    ...(cfg.moduleFilter !== undefined ? { moduleFilter: cfg.moduleFilter } : {}),
    totalModules: scopedModules.length,
    criticalModules: critical.length,
    coveredCriticalModules: covered.length,
    uncoveredCriticalModules: uncovered.length,
    understandingCoveragePct,
    aiSharePct: Math.min(1, Math.max(0, aiShare)) * 100,
    totalDebt,
    ...(source.commitsTotal !== undefined ? { commitsTotal: source.commitsTotal } : {}),
    uncoveredModules: uncovered,
    privacyNotice: AGGREGATE_PRIVACY_NOTICE,
  };
}
