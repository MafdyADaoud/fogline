import { renderFoglineCardHtml } from "./card.ts";
import { buildEntityFoglineCardModel, getFoglineEntityConfig, isFoglineAvailable } from "./entity.ts";
import type { AggregateTeamHealth, BackstageEntity } from "./types.ts";

export { escapeHtml, renderFoglineCardHtml } from "./card.ts";
export {
  AGGREGATE_PRIVACY_NOTICE,
  buildEntityFoglineCardModel,
  getFoglineEntityConfig,
  isFoglineAvailable,
} from "./entity.ts";
export {
  SUPPORTED_SNAPSHOT_SCHEMA_VERSION,
  loadAggregateSnapshotFile,
  loadOtlpMetricsFile,
  normalizeRelPath,
  parseAggregateSnapshot,
  parseOtlpMetricsPayload,
} from "./snapshot.ts";
export {
  DEFAULT_SNAPSHOT_PATH,
  FOGLINE_ANNOTATION_MODULE,
  FOGLINE_ANNOTATION_OTLP_SERVICE,
  FOGLINE_ANNOTATION_REPO,
  FOGLINE_ANNOTATION_SNAPSHOT_PATH,
} from "./types.ts";
export type {
  AggregateModuleSummary,
  AggregateTeamHealth,
  BackstageEntity,
  FoglineEntityCardModel,
  FoglineEntityConfig,
} from "./types.ts";

/** Framework-agnostic Backstage plugin descriptor (`id: "fogline"`). */
export const foglinePlugin = Object.freeze({
  id: "fogline",
  displayName: "Fogline Comprehension Health",
  aggregateOnly: true as const,
});

/** Entity card descriptor mirroring Backstage's entity content/card extension contract. */
export const EntityFoglineCard = Object.freeze({
  name: "EntityFoglineCard",
  plugin: foglinePlugin,
  isAvailable: isFoglineAvailable,
  getConfig: getFoglineEntityConfig,
  buildModel: buildEntityFoglineCardModel,
  renderHtml(entity: BackstageEntity, source: AggregateTeamHealth): string {
    return renderFoglineCardHtml(buildEntityFoglineCardModel(entity, source));
  },
});
