import { fogLevelLabel } from "./gutter";
import type { ModuleBrief, ModuleEvaluation } from "./types";

export const BRIEF_CSP = "default-src 'none'; style-src 'unsafe-inline'";

/** Escape untrusted strings before interpolating into Webview HTML. */
export function escapeHtml(input: string): string {
  return input
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

/** Build a pure offline 2-minute module brief from a WASM evaluation result. */
export function buildModuleBrief(
  repoName: string,
  evalResult: ModuleEvaluation,
): ModuleBrief {
  return {
    repoName,
    rootPath: evalResult.module.root_path,
    language: evalResult.module.language,
    files: [...evalResult.module.files].sort(),
    lineCount: evalResult.module.line_count,
    fanIn: evalResult.module.fan_in,
    myScore: evalResult.myScore,
    expertThreshold: evalResult.expertThreshold,
    fogLevel: evalResult.fogLevel,
    criticality: evalResult.criticality,
    isCritical: evalResult.isCritical,
    aiShare: evalResult.aiShare,
    experts: evalResult.experts,
    minExperts: evalResult.minExperts,
    coverageGap: evalResult.coverageGap,
    comprehensionDebt: evalResult.comprehensionDebt,
    mySignalCount: evalResult.module.my_signals.length,
    checkCommand: "fogline check",
  };
}

const BRIEF_CSS = `
  :root {
    --fg: var(--vscode-editor-foreground, #e6edf3);
    --bg: var(--vscode-editor-background, #0d1117);
    --muted: var(--vscode-descriptionForeground, #8b949e);
    --border: var(--vscode-panel-border, #30363d);
    --card: var(--vscode-sideBar-background, #161b22);
    --clear: #2ea043;
    --misty: #d29922;
    --fog: #8b949e;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    padding: 20px;
    font: 13px/1.5 system-ui, -apple-system, sans-serif;
    color: var(--fg);
    background: var(--bg);
    max-width: 780px;
  }
  h1 { margin: 0 0 4px; font-size: 20px; }
  h2 { margin: 0 0 8px; font-size: 14px; }
  .sub { color: var(--muted); margin: 0 0 16px; }
  .badge {
    display: inline-block;
    padding: 2px 8px;
    border-radius: 999px;
    font-weight: 600;
    font-size: 12px;
    border: 1px solid var(--border);
  }
  .badge-clear { color: var(--clear); border-color: var(--clear); }
  .badge-misty { color: var(--misty); border-color: var(--misty); }
  .badge-fog { color: var(--fog); border-color: var(--fog); }
  .grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
    gap: 10px;
    margin-bottom: 16px;
  }
  .card {
    background: var(--card);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 12px 14px;
    margin-bottom: 14px;
  }
  .metric { font-size: 20px; font-weight: 700; font-variant-numeric: tabular-nums; }
  .label { color: var(--muted); font-size: 11px; text-transform: uppercase; letter-spacing: 0.04em; }
  ul.files { margin: 6px 0 0; padding-left: 18px; font-family: ui-monospace, SFMono-Regular, monospace; font-size: 12px; }
  code { font-family: ui-monospace, SFMono-Regular, monospace; background: rgba(127, 127, 127, 0.16); padding: 1px 5px; border-radius: 4px; }
`;

/**
 * Render a self-contained, offline, XSS-safe Webview HTML document for a 2-minute module brief.
 * Includes a strict Content Security Policy (`default-src 'none'; style-src 'unsafe-inline'`).
 */
export function renderBriefHtml(brief: ModuleBrief): string {
  const status = fogLevelLabel(brief.fogLevel);
  const badgeClass = `badge badge-${brief.fogLevel}`;
  const aiPct = (brief.aiShare * 100).toFixed(1);
  const critLabel = brief.isCritical ? "Critical" : "Standard";
  const coverageText =
    brief.coverageGap === 0
      ? "Covered"
      : `${brief.coverageGap} expert${brief.coverageGap === 1 ? "" : "s"} short`;
  const filesHtml =
    brief.files.length === 0
      ? `<p class="sub">No files recorded in snapshot.</p>`
      : `<ul class="files">${brief.files.map((f) => `<li>${escapeHtml(f)}</li>`).join("")}</ul>`;

  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="${BRIEF_CSP}">
<meta name="referrer" content="no-referrer">
<title>Fogline 2-Minute Brief — ${escapeHtml(brief.rootPath)}</title>
<style>${BRIEF_CSS}</style>
</head>
<body>
  <h1>${escapeHtml(brief.rootPath)} <span class="${badgeClass}">${escapeHtml(status)}</span></h1>
  <p class="sub">${escapeHtml(brief.repoName)} · ${escapeHtml(brief.language)} · ${brief.lineCount} lines · fan-in ${brief.fanIn} · offline brief (no teammate data)</p>

  <div class="grid">
    <div class="card">
      <div class="label">Your Score vs θ</div>
      <div class="metric">${brief.myScore.toFixed(2)} / ${brief.expertThreshold.toFixed(2)}</div>
      <div class="sub">${brief.mySignalCount} personal signal${brief.mySignalCount === 1 ? "" : "s"}</div>
    </div>
    <div class="card">
      <div class="label">Criticality</div>
      <div class="metric">${brief.criticality.toFixed(2)}</div>
      <div class="sub">${escapeHtml(critLabel)}</div>
    </div>
    <div class="card">
      <div class="label">AI Share</div>
      <div class="metric">${aiPct}%</div>
      <div class="sub">Comprehension debt ${brief.comprehensionDebt.toFixed(2)}</div>
    </div>
    <div class="card">
      <div class="label">Coverage Gap</div>
      <div class="metric">${brief.experts} / ${brief.minExperts}</div>
      <div class="sub">${escapeHtml(coverageText)}</div>
    </div>
  </div>

  <section class="card">
    <h2>Files in this module (${brief.files.length})</h2>
    ${filesHtml}
  </section>

  <section class="card">
    <h2>Push back the fog</h2>
    <p class="sub">Want to turn this module from <strong>${escapeHtml(status)}</strong> toward <strong>Clear</strong>? Run a private self-check on your current changes:</p>
    <p><code>${escapeHtml(brief.checkCommand)}</code></p>
  </section>
</body>
</html>
`;
}

/**
 * Tracks session throttling and per-module muting for the "2-minute brief?" prompt.
 * Prompts only when `myScore < expertThreshold`, at most once per module per session,
 * and never for muted modules.
 */
export class UnfamiliarPromptController {
  private readonly offeredThisSession = new Set<string>();
  private readonly mutedModules = new Set<string>();

  constructor(initialMuted: Iterable<string> = []) {
    for (const mod of initialMuted) {
      this.mutedModules.add(mod);
    }
  }

  /** Return true if a prompt should be offered for this module evaluation. */
  shouldPrompt(moduleRoot: string, myScore: number, expertThreshold: number): boolean {
    if (myScore >= expertThreshold) {
      return false;
    }
    if (this.mutedModules.has(moduleRoot)) {
      return false;
    }
    if (this.offeredThisSession.has(moduleRoot)) {
      return false;
    }
    return true;
  }

  /** Record that the prompt was shown in the current session. */
  markOffered(moduleRoot: string): void {
    this.offeredThisSession.add(moduleRoot);
  }

  /** Record "Not Now" — stays quiet for the rest of the current session. */
  markDismissed(moduleRoot: string): void {
    this.offeredThisSession.add(moduleRoot);
  }

  /** Record "Mute Module" — persists across sessions via VS Code globalState/workspaceState. */
  muteModule(moduleRoot: string): void {
    this.mutedModules.add(moduleRoot);
    this.offeredThisSession.add(moduleRoot);
  }

  /** Clear all muted modules so prompts may reappear in future sessions. */
  clearMuted(): void {
    this.mutedModules.clear();
  }

  /** Export muted module root paths for persistence. */
  getMutedModules(): string[] {
    return [...this.mutedModules].sort();
  }
}
