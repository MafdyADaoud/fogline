import type { FoglineEntityCardModel } from "./types.ts";

/** Strictly escape untrusted strings before interpolating into HTML. */
export function escapeHtml(input: string): string {
  return input
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

/**
 * Render an aggregate-only, strictly HTML-escaped Backstage entity card view.
 * Contains zero member IDs, names, emails, individual scores, `best_score`, or snippets.
 */
export function renderFoglineCardHtml(model: FoglineEntityCardModel): string {
  const coverageText =
    model.understandingCoveragePct === null
      ? "N/A (no critical modules)"
      : `${model.understandingCoveragePct.toFixed(1)}%`;
  const scopeText =
    model.moduleFilter !== undefined
      ? ` · module filter <code>${escapeHtml(model.moduleFilter)}</code>`
      : "";
  const commitsMeta =
    model.commitsTotal !== undefined ? ` · ${model.commitsTotal} commits` : "";

  const uncoveredRows =
    model.uncoveredModules.length === 0
      ? `<p class="fogline-empty">All critical modules meet the expert floor.</p>`
      : `<table class="fogline-table">
          <thead>
            <tr>
              <th>Module</th>
              <th>Language</th>
              <th>Criticality</th>
              <th>Experts</th>
              <th>Debt</th>
            </tr>
          </thead>
          <tbody>
            ${model.uncoveredModules
              .map(
                (m) => `<tr>
                  <td><code>${escapeHtml(m.rootPath)}</code></td>
                  <td>${escapeHtml(m.language)}</td>
                  <td>${m.criticality.toFixed(2)}</td>
                  <td>${m.experts} / ${m.minExperts}</td>
                  <td>${m.comprehensionDebt.toFixed(2)}</td>
                </tr>`,
              )
              .join("")}
          </tbody>
        </table>`;

  return `<section class="fogline-card" data-source="${escapeHtml(model.source)}">
  <header class="fogline-header">
    <h2>Fogline Team Health — ${escapeHtml(model.entityName)}</h2>
    <p class="fogline-sub">${escapeHtml(model.repoLabel)}${scopeText}${commitsMeta} · source: ${escapeHtml(model.source)}</p>
  </header>
  <div class="fogline-grid">
    <div class="fogline-metric">
      <div class="fogline-label">Understanding Coverage</div>
      <div class="fogline-value">${escapeHtml(coverageText)}</div>
      <div class="fogline-meta">${model.coveredCriticalModules} / ${model.criticalModules} critical covered</div>
    </div>
    <div class="fogline-metric">
      <div class="fogline-label">AI Share</div>
      <div class="fogline-value">${model.aiSharePct.toFixed(1)}%</div>
      <div class="fogline-meta">${model.totalModules} modules tracked</div>
    </div>
    <div class="fogline-metric">
      <div class="fogline-label">Uncovered Critical</div>
      <div class="fogline-value">${model.uncoveredCriticalModules}</div>
      <div class="fogline-meta">Below min_experts floor</div>
    </div>
    <div class="fogline-metric">
      <div class="fogline-label">Total Comprehension Debt</div>
      <div class="fogline-value">${model.totalDebt.toFixed(2)}</div>
      <div class="fogline-meta">Formula 6 aggregate</div>
    </div>
  </div>
  <div class="fogline-section">
    <h3>Uncovered Critical Modules</h3>
    ${uncoveredRows}
  </div>
  <footer class="fogline-privacy">${escapeHtml(model.privacyNotice)}</footer>
</section>`;
}
