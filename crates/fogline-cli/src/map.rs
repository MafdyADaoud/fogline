//! Self-contained HTML fog-of-war map generator (`fogline map --html`).

use std::fmt::Write;

use crate::scan::{
    NO_EXPERTS_MESSAGE, ScanSummary, ScannedModule, best_vs_threshold, no_verified_experts,
};

const MAP_CSS: &str = "\
  :root { --bg:#0d1117; --card:#161b22; --fg:#e6edf3; --muted:#8b949e; --clear:#238636; --haze:#d29922; --fog:#f85149; --border:#30363d; }
  * { box-sizing:border-box; }
  body { margin:0; font:14px/1.5 system-ui,-apple-system,sans-serif; background:var(--bg); color:var(--fg); padding:24px; }
  h1 { margin:0 0 4px; font-size:22px; }
  .sub { color:var(--muted); margin:0 0 20px; }
  .kpis { display:grid; grid-template-columns:repeat(auto-fit,minmax(160px,1fr)); gap:12px; margin-bottom:20px; }
  .kpi { background:var(--card); border:1px solid var(--border); border-radius:8px; padding:12px 14px; }
  .kpi .label { color:var(--muted); font-size:12px; text-transform:uppercase; }
  .kpi .val { font-size:22px; font-weight:700; margin-top:4px; }
  .filters { display:flex; gap:8px; margin-bottom:16px; }
  button { background:var(--card); color:var(--fg); border:1px solid var(--border); border-radius:6px; padding:6px 12px; cursor:pointer; }
  button.active { border-color:#58a6ff; color:#58a6ff; }
  .grid { display:grid; grid-template-columns:repeat(auto-fill,minmax(280px,1fr)); gap:12px; }
  .card { background:var(--card); border:1px solid var(--border); border-left:5px solid var(--border); border-radius:8px; padding:14px; }
  .card.clear { border-left-color:var(--clear); }
  .card.haze { border-left-color:var(--haze); }
  .card.fog { border-left-color:var(--fog); opacity:0.92; }
  .card header { display:flex; justify-content:space-between; align-items:center; gap:8px; }
  .card h3 { margin:0; font-size:15px; word-break:break-word; }
  .badge { font-size:11px; padding:2px 6px; border-radius:999px; border:1px solid var(--border); color:var(--muted); }
  .badge.crit { border-color:var(--fog); color:var(--fog); }
  .meta { color:var(--muted); font-size:12px; margin:6px 0 12px; }
  dl { display:grid; grid-template-columns:repeat(2,1fr); gap:8px; margin:0; }
  dt { color:var(--muted); font-size:11px; }
  dd { margin:0; font-weight:600; }
  .notice { background:var(--card); border:1px solid var(--haze); border-radius:8px; padding:12px 14px; margin-bottom:20px; }";

fn escape_html(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

fn fog_class(module: &ScannedModule, min_experts: u32) -> &'static str {
    if module.experts >= min_experts {
        "clear"
    } else if module.experts > 0 {
        "haze"
    } else {
        "fog"
    }
}

/// Render a self-contained HTML fog-of-war map from a [`ScanSummary`].
#[must_use]
pub fn render_html_map(summary: &ScanSummary) -> String {
    let critical_count = summary.modules.iter().filter(|m| m.is_critical).count();
    let coverage_text = summary
        .report
        .understanding_coverage
        .map_or_else(|| "n/a".to_string(), |uc| format!("{:.1}%", uc * 100.0));

    let notice = if no_verified_experts(summary) {
        format!("<p class=\"notice\">{}</p>", escape_html(NO_EXPERTS_MESSAGE))
    } else {
        String::new()
    };

    let mut cards = String::new();
    for m in &summary.modules {
        let fog = fog_class(m, summary.min_experts);
        let crit_badge = if m.is_critical {
            "<span class=\"badge crit\">CRITICAL</span>"
        } else {
            "<span class=\"badge\">standard</span>"
        };
        let _ = writeln!(
            cards,
            "<article class=\"card {fog}\" data-critical=\"{}\" data-uncovered=\"{}\">\
             <header><h3>{}</h3>{crit_badge}</header>\
             <p class=\"meta\">{} · {} lines · {} commits · fan-in {}</p>\
             <dl>\
               <div><dt>Experts</dt><dd>{}/{}</dd></div>\
               <div><dt>Best score</dt><dd>{}</dd></div>\
               <div><dt>AI share</dt><dd>{:.1}%</dd></div>\
               <div><dt>Criticality</dt><dd>{:.2}</dd></div>\
               <div><dt>Debt</dt><dd>{:.2}</dd></div>\
             </dl>\
             </article>",
            m.is_critical,
            m.experts < summary.min_experts,
            escape_html(&m.root_path),
            escape_html(&m.language),
            m.line_count,
            m.commit_count,
            m.fan_in,
            m.experts,
            summary.min_experts,
            best_vs_threshold(m.best_score, summary.expert_threshold),
            m.ai_share * 100.0,
            m.criticality,
            m.comprehension_debt,
        );
    }

    format!(
        "<!doctype html>
<html lang=\"en\">
<head>
<meta charset=\"utf-8\">
<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">
<title>Fogline Map — {repo}</title>
<style>
{css}
</style>
</head>
<body>
  <h1>Fogline Fog-of-War Map — {repo}</h1>
  <p class=\"sub\">Commits scanned: {commits} · Modules: {mod_count} · Threshold θ = {thresh:.2} · Required experts E = {min_e}</p>
  <section class=\"kpis\">
    <div class=\"kpi\"><div class=\"label\">AI Share</div><div class=\"val\">{ai_pct:.1}%</div></div>
    <div class=\"kpi\"><div class=\"label\">Understanding Coverage</div><div class=\"val\">{coverage_text}</div></div>
    <div class=\"kpi\"><div class=\"label\">Critical Modules</div><div class=\"val\">{critical_count}</div></div>
    <div class=\"kpi\"><div class=\"label\">Total Debt</div><div class=\"val\">{total_debt:.2}</div></div>
  </section>
  {notice}
  <p class=\"sub\">Best score is the highest understanding score anyone has on a module, shown against θ.</p>
  <div class=\"filters\">
    <button class=\"active\" onclick=\"filterCards('all', this)\">All</button>
    <button onclick=\"filterCards('critical', this)\">Critical only</button>
    <button onclick=\"filterCards('uncovered', this)\">Uncovered (&lt; {min_e} experts)</button>
  </div>
  <section class=\"grid\">{cards}</section>
<script>
function filterCards(mode, btn) {{
  document.querySelectorAll('.filters button').forEach(b => b.classList.remove('active'));
  btn.classList.add('active');
  document.querySelectorAll('.card').forEach(c => {{
    const show = mode === 'all' || (mode === 'critical' && c.dataset.critical === 'true') || (mode === 'uncovered' && c.dataset.uncovered === 'true');
    c.style.display = show ? '' : 'none';
  }});
}}
</script>
</body>
</html>
",
        repo = escape_html(&summary.repo_name),
        commits = summary.commits_scanned,
        mod_count = summary.modules.len(),
        thresh = summary.expert_threshold,
        min_e = summary.min_experts,
        ai_pct = summary.ai_share * 100.0,
        total_debt = summary.report.total_debt,
        css = MAP_CSS,
    )
}

#[cfg(test)]
mod tests {
    use super::escape_html;

    #[test]
    fn escapes_untrusted_module_names_in_html() {
        assert_eq!(
            escape_html("<script>alert('x')</script>"),
            "&lt;script&gt;alert(&#39;x&#39;)&lt;/script&gt;"
        );
    }
}
