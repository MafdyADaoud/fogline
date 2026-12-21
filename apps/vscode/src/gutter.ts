import * as path from "node:path";
import type { FogLevel, ModuleEvaluation } from "./types";

/**
 * Classify a module's personal fog level from the user's own score against `expertThreshold` (θ):
 * - `clear`: score >= θ
 * - `misty`: 0 < score < θ
 * - `fog`: score <= 0 (untouched / no evidence)
 */
export function classifyFogLevel(score: number, expertThreshold: number): FogLevel {
  if (score >= expertThreshold) {
    return "clear";
  }
  if (score > 0) {
    return "misty";
  }
  return "fog";
}

export function fogLevelLabel(level: FogLevel): string {
  switch (level) {
    case "clear":
      return "Clear";
    case "misty":
      return "Misty";
    case "fog":
      return "Fog";
  }
}

export function gutterIconPath(extensionRoot: string, level: FogLevel): string {
  switch (level) {
    case "clear":
      return path.join(extensionRoot, "media", "fog-clear.svg");
    case "misty":
      return path.join(extensionRoot, "media", "fog-misty.svg");
    case "fog":
      return path.join(extensionRoot, "media", "fog-dense.svg");
  }
}

/**
 * Build gutter hover Markdown for one module.
 * Contains only the local user's score vs θ plus aggregate module stats — never teammates' data.
 */
export function formatGutterHoverMarkdown(evalResult: ModuleEvaluation): string {
  const status = fogLevelLabel(evalResult.fogLevel);
  const critTag = evalResult.isCritical ? " (critical)" : "";
  const aiPct = (evalResult.aiShare * 100).toFixed(1);
  return [
    `**Fogline · ${status}** — \`${evalResult.module.root_path}\``,
    "",
    `- Your score: **${evalResult.myScore.toFixed(2)}** / θ ${evalResult.expertThreshold.toFixed(2)}`,
    `- Criticality: **${evalResult.criticality.toFixed(2)}**${critTag}`,
    `- AI share: **${aiPct}%**`,
    `- Experts: **${evalResult.experts} / ${evalResult.minExperts}**`,
    "",
    "_Offline local evaluation via `fogline-wasm`. No teammate scores or names are included._",
  ].join("\n");
}

/**
 * Format compact status bar text showing your score vs θ, criticality, AI share, and experts.
 */
export function formatStatusBarText(evalResult: ModuleEvaluation): string {
  const status = fogLevelLabel(evalResult.fogLevel);
  const aiPct = Math.round(evalResult.aiShare * 100);
  return `Fogline: ${status} (${evalResult.myScore.toFixed(2)}/${evalResult.expertThreshold.toFixed(2)}) · AI ${aiPct}% · ${evalResult.experts}/${evalResult.minExperts} experts`;
}

/** Tooltip text for the status bar item (strictly local + aggregate). */
export function formatStatusBarTooltip(evalResult: ModuleEvaluation): string {
  const critTag = evalResult.isCritical ? " (critical)" : "";
  return [
    `Module: ${evalResult.module.root_path}`,
    `Your score: ${evalResult.myScore.toFixed(2)} / θ ${evalResult.expertThreshold.toFixed(2)} (${fogLevelLabel(evalResult.fogLevel)})`,
    `Criticality: ${evalResult.criticality.toFixed(2)}${critTag}`,
    `AI share: ${(evalResult.aiShare * 100).toFixed(1)}%`,
    `Experts: ${evalResult.experts}/${evalResult.minExperts}`,
    "Click to open the 2-minute offline module brief.",
  ].join("\n");
}
