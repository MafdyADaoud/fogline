//! OpenTelemetry OTLP/HTTP JSON export of aggregate team metrics (`P5-06`).
//!
//! Security and privacy invariants (non-negotiable):
//! - Draws strictly from [`SqliteStore::compliance_report`], which returns aggregate counts and
//!   per-module coverage status without member IDs, display names, emails, individual scores,
//!   `best_score`, self-check answer text, or source code snippets.
//! - Zero audit log entries are exported to metrics collectors.
//! - Enforces strict URL validation (no whitespace, control chars, userinfo, backslashes,
//!   percent-encoded authorities, or non-http(s) schemes). Allows plain `http://` only for
//!   local/private/cluster-internal endpoints; requires `https://` for remote collectors.
//! - When `FOGLINE_AIRGAPPED` is truthy (`1`, `true`, `yes`), refuses non-local collectors (even
//!   over HTTPS) before any network request is attempted.
//! - Caps HTTP response bodies at 512 KiB and redacts all `--header` values in `Debug` and errors.

use std::collections::BTreeSet;
use std::env;
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use fogline_core::comprehension_debt;
use fogline_platforms::transport::{HttpMethod, HttpRequest, HttpTransport, ReqwestTransport};
use fogline_store::{ComplianceReportData, SqliteStore};
use serde_json::{Value, json};
use url::Url;

use crate::glob::{glob_match, normalize_rel_path};
use crate::llm_env::{is_airgapped, validate_airgapped_endpoint};
use crate::policy_cmd::{load_policy_file, load_repo_policy_or_default};
use crate::report::resolve_period;
use crate::scan::repo_id_for;
use crate::ticket::redact_secrets;

/// Default local OTLP/HTTP metrics endpoint.
pub const DEFAULT_OTLP_METRICS_ENDPOINT: &str = "http://localhost:4318/v1/metrics";
/// Standard OpenTelemetry environment variable for the metrics OTLP endpoint.
pub const OTEL_EXPORTER_OTLP_METRICS_ENDPOINT_ENV: &str = "OTEL_EXPORTER_OTLP_METRICS_ENDPOINT";
/// Standard OpenTelemetry environment variable for the base OTLP endpoint.
pub const OTEL_EXPORTER_OTLP_ENDPOINT_ENV: &str = "OTEL_EXPORTER_OTLP_ENDPOINT";
/// Upper bound on raw HTTP response body bytes accepted from an OTLP collector (512 KiB).
pub const MAX_OTLP_RESPONSE_BYTES: usize = 512 * 1024;
/// Default lookback window in days.
pub const DEFAULT_OTEL_DAYS: u32 = 30;

/// CLI arguments for `fogline otel`.
#[derive(clap::Args)]
pub struct OtelCliArgs {
    /// Repository root path.
    #[arg(default_value = ".")]
    pub path: PathBuf,
    /// OTLP/HTTP JSON metrics endpoint URL.
    #[arg(long)]
    pub endpoint: Option<String>,
    /// Extra HTTP header in `KEY=VALUE` format (repeatable; values are redacted in logs/errors).
    #[arg(long = "header")]
    pub headers: Vec<String>,
    /// `service.name` resource attribute (defaults to repository name).
    #[arg(long)]
    pub service_name: Option<String>,
    /// Lookback window in days for commits (`0` includes all history).
    #[arg(long, default_value_t = DEFAULT_OTEL_DAYS)]
    pub days: u32,
    /// Local `SQLite` database path (defaults to `<path>/.fogline/fogline.db`).
    #[arg(long)]
    pub db: Option<PathBuf>,
    /// Path to an explicit `.fogline.yml` policy file.
    #[arg(long = "policy")]
    pub policy_file: Option<PathBuf>,
    /// Write the OTLP/HTTP JSON payload to a file.
    #[arg(long)]
    pub out: Option<PathBuf>,
    /// Build (and optionally write via `--out`) the OTLP JSON payload without sending HTTP.
    #[arg(long)]
    pub dry_run: bool,
}

/// Validated OTLP/HTTP exporter configuration with redacted header values in `Debug`.
#[derive(Clone, PartialEq, Eq)]
pub struct OtelConfig {
    /// Validated OTLP/HTTP metrics endpoint URL.
    pub endpoint: String,
    /// Extra request headers (`Debug` always prints `[REDACTED]` for values).
    pub headers: Vec<(String, String)>,
    /// Resource `service.name` attribute.
    pub service_name: String,
}

impl fmt::Debug for OtelConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let redacted_headers: Vec<(&str, &str)> =
            self.headers.iter().map(|(k, _)| (k.as_str(), "[REDACTED]")).collect();
        f.debug_struct("OtelConfig")
            .field("endpoint", &self.endpoint)
            .field("headers", &redacted_headers)
            .field("service_name", &self.service_name)
            .finish()
    }
}

impl OtelConfig {
    /// Build and validate an [`OtelConfig`].
    ///
    /// # Errors
    ///
    /// Returns an error if the endpoint fails URL/TLS/air-gap validation, any header is
    /// malformed, or `service_name` is blank.
    pub fn new(
        endpoint: &str,
        raw_headers: &[String],
        service_name: impl Into<String>,
        airgapped: bool,
    ) -> Result<Self> {
        let parsed = validate_otlp_endpoint(endpoint, airgapped)?;
        let mut headers = Vec::with_capacity(raw_headers.len());
        for raw in raw_headers {
            headers.push(parse_header(raw)?);
        }
        let service_name = service_name.into().trim().to_string();
        if service_name.is_empty() {
            bail!("OTLP service name must not be empty");
        }
        Ok(Self { endpoint: parsed.to_string(), headers, service_name })
    }

    /// All header values to redact from error messages (every `--header` value is treated as
    /// secret so credentials can never leak regardless of header name).
    #[must_use]
    pub fn secrets(&self) -> Vec<String> {
        let mut secrets = Vec::new();
        for (k, v) in &self.headers {
            let trimmed = v.trim();
            if !trimmed.is_empty() {
                secrets.push(trimmed.to_string());
                if let Some(rest) = trimmed.strip_prefix("Bearer ").map(str::trim)
                    && !rest.is_empty()
                {
                    secrets.push(rest.to_string());
                }
            }
            if is_sensitive_header_name(k) && !v.is_empty() && v != trimmed {
                secrets.push(v.clone());
            }
        }
        secrets
    }
}

/// Return whether a header name matches common credential header keywords.
#[must_use]
pub fn is_sensitive_header_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.contains("authorization")
        || lower.contains("token")
        || lower.contains("key")
        || lower.contains("secret")
}

/// HTTP-transport-backed OTLP/HTTP JSON metrics exporter.
#[derive(Debug, Clone)]
pub struct OtelExporter<T = ReqwestTransport> {
    config: OtelConfig,
    transport: T,
    airgapped: bool,
}

impl<T: HttpTransport> OtelExporter<T> {
    /// Construct an [`OtelExporter`] with the supplied [`HttpTransport`] and air-gap flag.
    #[must_use]
    pub const fn new(config: OtelConfig, transport: T, airgapped: bool) -> Self {
        Self { config, transport, airgapped }
    }

    /// Export an OTLP/HTTP JSON `ExportMetricsServiceRequest` payload via HTTP `POST`.
    ///
    /// # Errors
    ///
    /// Returns an error if endpoint validation or air-gap enforcement fails, the response exceeds
    /// [`MAX_OTLP_RESPONSE_BYTES`], transport fails, or the collector returns a non-2xx status.
    /// All configured header values are redacted from errors.
    pub async fn export(&self, payload: &Value) -> Result<u16> {
        let _ = validate_otlp_endpoint(&self.config.endpoint, self.airgapped)?;
        let secrets = self.config.secrets();

        let mut headers = Vec::with_capacity(self.config.headers.len() + 2);
        headers.push(("Content-Type".to_string(), "application/json".to_string()));
        headers.push(("Accept".to_string(), "application/json".to_string()));
        for (name, value) in &self.config.headers {
            headers.push((name.clone(), value.clone()));
        }

        let req = HttpRequest {
            method: HttpMethod::Post,
            url: self.config.endpoint.clone(),
            headers,
            body: Some(payload.to_string()),
        };

        let resp = self.transport.send(req).await.map_err(|e| {
            anyhow::anyhow!(
                "OTLP metrics export failed: {}",
                redact_secrets(&e.to_string(), &secrets)
            )
        })?;
        enforce_response_bounds(&resp.headers, &resp.body)
            .map_err(|e| anyhow::anyhow!("{}", redact_secrets(&e.to_string(), &secrets)))?;
        if !(200..300).contains(&resp.status) {
            bail!("OTLP collector returned HTTP {}", resp.status);
        }
        Ok(resp.status)
    }
}

/// Entry point for `fogline otel`.
///
/// # Errors
///
/// Returns an error if the database is missing, policy loading fails, endpoint/headers are
/// invalid, air-gap policy blocks the collector, writing `--out` fails, or HTTP export fails.
pub fn run_otel_command(args: &OtelCliArgs) -> Result<()> {
    let now_secs = current_unix_secs();
    let (since_secs, until_secs) = resolve_period(None, None, args.days, now_secs)?;

    let resolved = match args.policy_file.as_deref() {
        Some(path) => load_policy_file(path)?.1,
        None => load_repo_policy_or_default(&args.path)?,
    };
    let policy = &resolved.policy;

    let db_path = args.db.clone().unwrap_or_else(|| args.path.join(".fogline").join("fogline.db"));
    if !db_path.is_file() {
        bail!("no scan database at `{}`; run `fogline scan` first", db_path.display());
    }

    let endpoint = resolve_otlp_endpoint_from_env(args.endpoint.as_deref());
    let airgapped = is_airgapped();
    let _ = validate_otlp_endpoint(&endpoint, airgapped)?;

    let canonical = args.path.canonicalize().unwrap_or_else(|_| args.path.clone());
    let canonical_str = canonical.to_string_lossy().into_owned();
    let raw_str = args.path.to_string_lossy().into_owned();
    let fallback_repo_name = canonical
        .file_name()
        .map_or_else(|| "repository".to_string(), |n| n.to_string_lossy().into_owned());

    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    let report = rt.block_on(async {
        let store = SqliteStore::open_path(&db_path)
            .await
            .with_context(|| format!("failed to open `{}`", db_path.display()))?;

        let repo_id = if let Some(repo) = store.get_repo_by_root_path(&canonical_str).await? {
            repo.id
        } else if let Some(repo) = store.get_repo_by_root_path(&raw_str).await? {
            repo.id
        } else {
            repo_id_for(&fallback_repo_name, &canonical_str)
        };

        let modules = store.list_repo_modules(&repo_id).await?;
        let mut listed_critical_paths = BTreeSet::new();
        for module in &modules {
            let norm = normalize_rel_path(&module.root_path);
            if !norm.is_empty()
                && policy.scoring.critical_paths.iter().any(|pat| glob_match(pat, &norm))
            {
                listed_critical_paths.insert(module.root_path.clone());
            }
        }

        store
            .compliance_report(
                &repo_id,
                since_secs,
                until_secs,
                policy.scoring.expert_threshold,
                policy.scoring.critical_threshold,
                policy.scoring.min_experts,
                &listed_critical_paths,
                None,
                now_secs,
            )
            .await
            .with_context(|| {
                format!(
                    "failed to build aggregate metrics for `{}` (run `fogline scan` first)",
                    args.path.display()
                )
            })
    })?;

    let service_name = args
        .service_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(&report.repo_name);
    let config = OtelConfig::new(&endpoint, &args.headers, service_name, airgapped)?;
    let payload = build_otlp_metrics_payload(&report, &config.service_name, now_secs);

    if let Some(out_path) = args.out.as_deref() {
        write_payload_file(out_path, &payload)?;
    }

    let metric_count = count_metrics(&payload);
    if args.dry_run {
        match args.out.as_deref() {
            Some(out_path) => println!(
                "Built aggregate OTLP/HTTP metrics payload for `{}` ({} metrics, {} modules) -> `{}` (dry run; nothing sent).",
                report.repo_name,
                metric_count,
                report.total_modules,
                out_path.display()
            ),
            None => println!(
                "{}",
                serde_json::to_string_pretty(&payload)
                    .context("failed to serialize OTLP JSON payload")?
            ),
        }
        return Ok(());
    }

    let transport = ReqwestTransport::new().context("failed to initialize HTTP transport")?;
    let exporter = OtelExporter::new(config.clone(), transport, airgapped);
    let status = rt.block_on(exporter.export(&payload))?;
    println!(
        "Exported aggregate OTLP/HTTP metrics for `{}` ({} metrics, {} modules) to `{}` (HTTP {status}).",
        report.repo_name, metric_count, report.total_modules, config.endpoint
    );
    Ok(())
}

/// Resolve the OTLP/HTTP metrics endpoint from `--endpoint`, standard env vars, or default.
#[must_use]
pub fn resolve_otlp_endpoint_from_env(explicit: Option<&str>) -> String {
    let metrics_env = env::var(OTEL_EXPORTER_OTLP_METRICS_ENDPOINT_ENV).ok();
    let base_env = env::var(OTEL_EXPORTER_OTLP_ENDPOINT_ENV).ok();
    resolve_otlp_endpoint(explicit, metrics_env.as_deref(), base_env.as_deref())
}

/// Pure endpoint resolver following OpenTelemetry precedence rules:
/// 1. `--endpoint`
/// 2. `OTEL_EXPORTER_OTLP_METRICS_ENDPOINT`
/// 3. `OTEL_EXPORTER_OTLP_ENDPOINT` + `/v1/metrics` (without double-slash)
/// 4. [`DEFAULT_OTLP_METRICS_ENDPOINT`]
#[must_use]
pub fn resolve_otlp_endpoint(
    explicit: Option<&str>,
    metrics_env: Option<&str>,
    base_env: Option<&str>,
) -> String {
    if let Some(url) = non_empty_trimmed(explicit) {
        return url.to_string();
    }
    if let Some(url) = non_empty_trimmed(metrics_env) {
        return url.to_string();
    }
    if let Some(base) = non_empty_trimmed(base_env) {
        return append_metrics_path(base);
    }
    DEFAULT_OTLP_METRICS_ENDPOINT.to_string()
}

fn append_metrics_path(base: &str) -> String {
    let trimmed = base.trim_end_matches('/');
    if trimmed.ends_with("/v1/metrics") {
        trimmed.to_string()
    } else {
        format!("{trimmed}/v1/metrics")
    }
}

/// Strictly validate an OTLP/HTTP endpoint URL.
///
/// Rejects empty URLs, whitespace/control chars, userinfo (`@`), backslashes (`\`),
/// percent-encoded authorities (`%`), and non-http(s) schemes. Allows `http://` only for
/// local/private/cluster-internal endpoints (reusing [`validate_airgapped_endpoint`]); requires
/// `https://` for remote collectors. When `airgapped` is `true`, public collectors are refused
/// even over HTTPS.
///
/// # Errors
///
/// Returns an error describing the rejected URL property.
pub fn validate_otlp_endpoint(raw_url: &str, airgapped: bool) -> Result<Url> {
    if raw_url.is_empty() {
        bail!("OTLP endpoint URL must not be empty");
    }
    if raw_url.chars().any(|c| c.is_whitespace() || c.is_control()) {
        bail!("OTLP endpoint URL must not contain whitespace or control characters");
    }
    let trimmed = raw_url;

    let Some((_, after_scheme)) = trimmed.split_once("://") else {
        bail!("OTLP endpoint URL `{trimmed}` must use http:// or https://");
    };
    let authority_end = after_scheme.find(['/', '?', '#']).unwrap_or(after_scheme.len());
    let raw_authority = &after_scheme[..authority_end];
    if raw_authority.is_empty() {
        bail!("OTLP endpoint URL `{trimmed}` must include a host");
    }
    if raw_authority.contains('@') || raw_authority.contains('\\') || raw_authority.contains('%') {
        bail!(
            "OTLP endpoint URL must not contain userinfo, backslashes, or percent-encoded authorities"
        );
    }

    let parsed = Url::parse(trimmed).context("invalid OTLP endpoint URL")?;
    if !matches!(parsed.scheme(), "http" | "https") {
        bail!("OTLP endpoint URL must use http:// or https:// (got `{}://`)", parsed.scheme());
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        bail!("OTLP endpoint URL must not contain embedded userinfo credentials");
    }
    if parsed.host_str().is_none_or(str::is_empty) {
        bail!("OTLP endpoint URL must include a host");
    }

    if airgapped {
        validate_airgapped_endpoint(trimmed).map_err(|msg| anyhow::anyhow!("{msg}"))?;
    } else if parsed.scheme() == "http" {
        validate_airgapped_endpoint(trimmed).map_err(|_| {
            anyhow::anyhow!(
                "OTLP endpoint `{trimmed}` uses plain http:// for a non-local host; use https:// for remote collectors"
            )
        })?;
    }

    Ok(parsed)
}

/// Parse one `KEY=VALUE` HTTP header argument without allowing CRLF injection.
///
/// # Errors
///
/// Returns an error if `raw` lacks `=`, has an empty or invalid header name, or contains control
/// characters.
pub fn parse_header(raw: &str) -> Result<(String, String)> {
    let Some((raw_name, raw_value)) = raw.split_once('=') else {
        bail!("invalid --header value (expected KEY=VALUE)");
    };
    let name = raw_name.trim();
    let value = raw_value.trim();
    if name.is_empty() {
        bail!("invalid --header: header name must not be empty");
    }
    if !name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.')) {
        bail!("invalid --header name `{name}`");
    }
    if value.chars().any(char::is_control) {
        bail!("invalid --header `{name}`: value must not contain control characters");
    }
    Ok((name.to_string(), value.to_string()))
}

fn enforce_response_bounds(headers: &[(String, String)], body: &str) -> Result<()> {
    if let Some((_, val)) = headers.iter().find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
        && let Ok(len) = val.trim().parse::<usize>()
        && len > MAX_OTLP_RESPONSE_BYTES
    {
        bail!(
            "OTLP collector response exceeds maximum allowed size ({len} > {MAX_OTLP_RESPONSE_BYTES} bytes)"
        );
    }
    if body.len() > MAX_OTLP_RESPONSE_BYTES {
        bail!(
            "OTLP collector response exceeds maximum allowed size ({} > {MAX_OTLP_RESPONSE_BYTES} bytes)",
            body.len()
        );
    }
    Ok(())
}

/// Build an OTLP/HTTP JSON `ExportMetricsServiceRequest` containing strictly aggregate repository
/// and module metrics.
///
/// Never includes member IDs, display names, emails, individual scores, `best_score`, self-check
/// answers, audit entries, or source code snippets.
#[must_use]
pub fn build_otlp_metrics_payload(
    report: &ComplianceReportData,
    service_name: &str,
    now_secs: i64,
) -> Value {
    let ts_secs = u64::try_from(now_secs.max(0)).unwrap_or(0);
    let time_unix_nano = (u128::from(ts_secs) * 1_000_000_000).to_string();

    let (comprehension_debt_total, module_metrics) =
        build_module_metrics(&report.modules, report.ai_share, &time_unix_nano);
    let mut metrics = build_repo_metrics(report, comprehension_debt_total, &time_unix_nano);
    metrics.extend(module_metrics);

    json!({
        "resourceMetrics": [
            {
                "resource": {
                    "attributes": [
                        str_attr("service.name", service_name),
                        str_attr("telemetry.sdk.name", "fogline"),
                        str_attr("fogline.repo.name", &report.repo_name),
                        bool_attr("fogline.privacy.aggregate_only", true),
                        bool_attr("fogline.privacy.consenting_experts_only", true),
                    ]
                },
                "scopeMetrics": [
                    {
                        "scope": {
                            "name": "fogline",
                            "version": env!("CARGO_PKG_VERSION"),
                        },
                        "metrics": metrics,
                    }
                ]
            }
        ]
    })
}

fn build_repo_metrics(
    report: &ComplianceReportData,
    comprehension_debt_total: f64,
    time_unix_nano: &str,
) -> Vec<Value> {
    let uncovered_critical_modules =
        report.critical_modules.saturating_sub(report.covered_critical_modules);
    let mut metrics = Vec::with_capacity(8);
    if let Some(coverage) = report.understanding_coverage {
        metrics.push(gauge_metric(
            "fogline.repo.understanding_coverage",
            "Fraction of critical modules meeting the policy min_experts floor.",
            "1",
            &[dp_double(time_unix_nano, coverage, Vec::new())],
        ));
    }
    metrics.push(gauge_metric(
        "fogline.repo.ai_share",
        "Share of AI-attributed lines added during the reporting window.",
        "1",
        &[dp_double(time_unix_nano, report.ai_share, Vec::new())],
    ));
    metrics.push(gauge_metric(
        "fogline.repo.critical_modules",
        "Number of critical modules under the resolved policy.",
        "{module}",
        &[dp_int(time_unix_nano, report.critical_modules as u64, Vec::new())],
    ));
    metrics.push(gauge_metric(
        "fogline.repo.covered_critical_modules",
        "Number of critical modules meeting the min_experts floor.",
        "{module}",
        &[dp_int(time_unix_nano, report.covered_critical_modules as u64, Vec::new())],
    ));
    metrics.push(gauge_metric(
        "fogline.repo.uncovered_critical_modules",
        "Number of critical modules below the min_experts floor.",
        "{module}",
        &[dp_int(time_unix_nano, uncovered_critical_modules as u64, Vec::new())],
    ));
    metrics.push(gauge_metric(
        "fogline.repo.total_modules",
        "Total modules tracked for the repository.",
        "{module}",
        &[dp_int(time_unix_nano, report.total_modules as u64, Vec::new())],
    ));
    metrics.push(gauge_metric(
        "fogline.repo.comprehension_debt_total",
        "Sum of Formula 6 comprehension debt across all modules.",
        "1",
        &[dp_double(time_unix_nano, comprehension_debt_total, Vec::new())],
    ));
    metrics.push(gauge_metric(
        "fogline.repo.commits_total",
        "Commits recorded during the reporting window.",
        "{commit}",
        &[dp_int(time_unix_nano, report.commits_in_period, Vec::new())],
    ));
    metrics
}

fn build_module_metrics(
    modules: &[fogline_store::ComplianceModuleRow],
    repo_ai_share: f64,
    time_unix_nano: &str,
) -> (f64, Vec<Value>) {
    if modules.is_empty() {
        return (0.0, Vec::new());
    }
    let mut comprehension_debt_total = 0.0_f64;
    let mut crit_pts = Vec::with_capacity(modules.len());
    let mut expert_pts = Vec::with_capacity(modules.len());
    let mut min_expert_pts = Vec::with_capacity(modules.len());
    let mut debt_pts = Vec::with_capacity(modules.len());
    let mut line_pts = Vec::with_capacity(modules.len());

    for m in modules {
        let debt = comprehension_debt(m.criticality, m.expert_count, m.min_experts, repo_ai_share);
        comprehension_debt_total += debt;
        let attrs = vec![
            str_attr("fogline.module.path", &m.root_path),
            str_attr("fogline.module.language", &m.language),
            bool_attr("fogline.module.critical", m.is_critical),
        ];
        crit_pts.push(dp_double(time_unix_nano, m.criticality, attrs.clone()));
        expert_pts.push(dp_int(time_unix_nano, u64::from(m.expert_count), attrs.clone()));
        min_expert_pts.push(dp_int(time_unix_nano, u64::from(m.min_experts), attrs.clone()));
        debt_pts.push(dp_double(time_unix_nano, debt, attrs.clone()));
        line_pts.push(dp_int(time_unix_nano, m.line_count, attrs));
    }

    let metrics = vec![
        gauge_metric(
            "fogline.module.criticality",
            "Effective module criticality in [0, 1].",
            "1",
            &crit_pts,
        ),
        gauge_metric(
            "fogline.module.experts",
            "Aggregate count of consenting experts meeting the policy expert_threshold.",
            "{expert}",
            &expert_pts,
        ),
        gauge_metric(
            "fogline.module.min_experts",
            "Minimum experts required for the module by policy.",
            "{expert}",
            &min_expert_pts,
        ),
        gauge_metric(
            "fogline.module.comprehension_debt",
            "Formula 6 comprehension debt for the module.",
            "1",
            &debt_pts,
        ),
        gauge_metric(
            "fogline.module.line_count",
            "Total source lines in the module.",
            "{line}",
            &line_pts,
        ),
    ];
    (comprehension_debt_total, metrics)
}

fn gauge_metric(name: &str, description: &str, unit: &str, data_points: &[Value]) -> Value {
    json!({
        "name": name,
        "description": description,
        "unit": unit,
        "gauge": {
            "dataPoints": data_points,
        }
    })
}

fn dp_double(time_unix_nano: &str, value: f64, attributes: Vec<Value>) -> Value {
    let safe_value = if value.is_finite() { value } else { 0.0 };
    let mut point = json!({
        "timeUnixNano": time_unix_nano,
        "asDouble": safe_value,
    });
    if !attributes.is_empty() {
        point["attributes"] = Value::Array(attributes);
    }
    point
}

fn dp_int(time_unix_nano: &str, value: u64, attributes: Vec<Value>) -> Value {
    let mut point = json!({
        "timeUnixNano": time_unix_nano,
        "asInt": value.to_string(),
    });
    if !attributes.is_empty() {
        point["attributes"] = Value::Array(attributes);
    }
    point
}

fn str_attr(key: &str, value: &str) -> Value {
    json!({ "key": key, "value": { "stringValue": value } })
}

fn bool_attr(key: &str, value: bool) -> Value {
    json!({ "key": key, "value": { "boolValue": value } })
}

fn count_metrics(payload: &Value) -> usize {
    payload["resourceMetrics"][0]["scopeMetrics"][0]["metrics"].as_array().map_or(0, Vec::len)
}

fn write_payload_file(out: &Path, payload: &Value) -> Result<()> {
    if let Some(parent) = out.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .with_context(|| format!("failed to create directory `{}`", parent.display()))?;
    }
    let rendered =
        serde_json::to_string_pretty(payload).context("failed to serialize OTLP JSON payload")?;
    fs::write(out, format!("{rendered}\n"))
        .with_context(|| format!("failed to write `{}`", out.display()))
}

fn non_empty_trimmed(val: Option<&str>) -> Option<&str> {
    val.map(str::trim).filter(|s| !s.is_empty())
}

fn current_unix_secs() -> i64 {
    let secs = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
    i64::try_from(secs).unwrap_or(i64::MAX)
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use fogline_platforms::PlatformError;
    use fogline_platforms::transport::{HttpResponse, TransportFuture};
    use fogline_store::{ComplianceAuditEntry, ComplianceModuleRow, ComplianceSignalCounts};

    use super::*;

    #[derive(Clone)]
    struct MockOtelTransport {
        requests: Arc<Mutex<Vec<HttpRequest>>>,
        response: Result<HttpResponse, String>,
    }

    impl MockOtelTransport {
        fn ok(status: u16, headers: Vec<(String, String)>, body: String) -> Self {
            Self {
                requests: Arc::new(Mutex::new(Vec::new())),
                response: Ok(HttpResponse { status, headers, body }),
            }
        }

        fn err(msg: &str) -> Self {
            Self { requests: Arc::new(Mutex::new(Vec::new())), response: Err(msg.to_string()) }
        }

        fn requests(&self) -> Vec<HttpRequest> {
            self.requests.lock().expect("lock").clone()
        }
    }

    impl HttpTransport for MockOtelTransport {
        fn send(&self, req: HttpRequest) -> TransportFuture<'_> {
            self.requests.lock().expect("lock").push(req);
            let resp = self.response.clone().map_err(PlatformError::Transport);
            Box::pin(async move { resp })
        }
    }

    fn sample_report(with_critical: bool) -> ComplianceReportData {
        ComplianceReportData {
            repo_id: "repo:demo:1".to_string(),
            repo_name: "demo-repo".to_string(),
            period_since: 1_760_000_000,
            period_until: 1_762_592_000,
            generated_at: 1_762_592_000,
            expert_threshold: 0.6,
            critical_threshold: 0.5,
            min_experts: 2,
            commits_in_period: 17,
            ai_lines: 40,
            human_lines: 60,
            unknown_lines: 0,
            ai_share: 0.4,
            total_modules: 2,
            critical_modules: usize::from(with_critical),
            covered_critical_modules: 0,
            understanding_coverage: with_critical.then_some(0.0),
            signals: ComplianceSignalCounts::default(),
            self_checks_created: 0,
            self_checks_completed: 0,
            self_checks_pending: 0,
            self_checks_expired: 0,
            gate_bypasses_accepted: 0,
            gate_bypasses_rejected: 0,
            modules: vec![
                ComplianceModuleRow {
                    module_id: "mod-pay".to_string(),
                    root_path: "src/payments".to_string(),
                    name: "payments".to_string(),
                    language: "rust".to_string(),
                    line_count: 500,
                    criticality: if with_critical { 0.8 } else { 0.2 },
                    is_critical: with_critical,
                    expert_count: 1,
                    min_experts: 2,
                    meets_expert_floor: !with_critical,
                    review_signals: 2,
                    understanding_signals: 1,
                    approve_only_signals: 0,
                    ai_accepted_signals: 1,
                    human_authored_signals: 1,
                },
                ComplianceModuleRow {
                    module_id: "mod-util".to_string(),
                    root_path: "src/util".to_string(),
                    name: "util".to_string(),
                    language: "rust".to_string(),
                    line_count: 120,
                    criticality: 0.1,
                    is_critical: false,
                    expert_count: 2,
                    min_experts: 2,
                    meets_expert_floor: true,
                    review_signals: 1,
                    understanding_signals: 0,
                    approve_only_signals: 0,
                    ai_accepted_signals: 0,
                    human_authored_signals: 1,
                },
            ],
            audit_entries: vec![ComplianceAuditEntry {
                actor_ref: "actor:deadbeef1234".to_string(),
                action: "gate_bypass".to_string(),
                target: "demo-repo#7".to_string(),
                summary: "should never appear in otel".to_string(),
                at: 1_762_000_000,
            }],
        }
    }

    fn find_metric<'a>(payload: &'a Value, name: &str) -> Option<&'a Value> {
        payload["resourceMetrics"][0]["scopeMetrics"][0]["metrics"]
            .as_array()?
            .iter()
            .find(|m| m["name"].as_str() == Some(name))
    }

    #[test]
    fn endpoint_resolution_follows_otel_precedence_and_appends_path_cleanly() {
        assert_eq!(resolve_otlp_endpoint(None, None, None), DEFAULT_OTLP_METRICS_ENDPOINT);
        assert_eq!(
            resolve_otlp_endpoint(None, None, Some("https://otel.example.com")),
            "https://otel.example.com/v1/metrics"
        );
        assert_eq!(
            resolve_otlp_endpoint(None, None, Some("https://otel.example.com///")),
            "https://otel.example.com/v1/metrics"
        );
        assert_eq!(
            resolve_otlp_endpoint(None, None, Some("https://otel.example.com/v1/metrics/")),
            "https://otel.example.com/v1/metrics"
        );
        assert_eq!(
            resolve_otlp_endpoint(
                None,
                Some("https://metrics.example.com/custom"),
                Some("https://otel.example.com"),
            ),
            "https://metrics.example.com/custom"
        );
        assert_eq!(
            resolve_otlp_endpoint(
                Some("https://cli.example.com/v1/metrics"),
                Some("https://metrics.example.com/custom"),
                Some("https://otel.example.com"),
            ),
            "https://cli.example.com/v1/metrics"
        );
    }

    #[test]
    fn url_validation_enforces_tls_airgap_and_rejects_tricks() {
        // Local/private/cluster allowed with http:// when not blocked.
        for ok in [
            "http://localhost:4318/v1/metrics",
            "http://127.0.0.1:4318/v1/metrics",
            "http://10.0.0.5:4318/v1/metrics",
            "http://otel-collector.monitoring.svc.cluster.local:4318/v1/metrics",
            "http://otel:4318/v1/metrics",
        ] {
            assert!(validate_otlp_endpoint(ok, false).is_ok(), "non-airgap should allow {ok}");
            assert!(validate_otlp_endpoint(ok, true).is_ok(), "airgap should allow {ok}");
        }

        // Public HTTPS allowed only when airgapped is false.
        assert!(validate_otlp_endpoint("https://otel.example.com/v1/metrics", false).is_ok());
        assert!(validate_otlp_endpoint("https://otel.example.com/v1/metrics", true).is_err());

        // Remote plain HTTP rejected always.
        assert!(validate_otlp_endpoint("http://otel.example.com/v1/metrics", false).is_err());
        assert!(validate_otlp_endpoint("http://8.8.8.8:4318/v1/metrics", false).is_err());

        // Malformed / deceptive URLs rejected always.
        for bad in [
            "",
            "   ",
            "ftp://localhost:4318/v1/metrics",
            "https://user:pass@otel.example.com/v1/metrics",
            "http://localhost@otel.example.com/v1/metrics",
            "http://localhost\\@otel.example.com/v1/metrics",
            "http://127%2e0%2e0%2e1:4318/v1/metrics",
            "https://otel.example.com/v1/metrics\n",
            "https://otel.example.com/v1/ metrics",
            "http:///v1/metrics",
        ] {
            assert!(validate_otlp_endpoint(bad, false).is_err(), "should reject {bad:?}");
        }
    }

    #[test]
    fn otlp_payload_matches_schema_omits_coverage_when_no_critical_modules_and_omits_audit_data() {
        let payload =
            build_otlp_metrics_payload(&sample_report(true), "fogline-demo", 1_762_592_000);
        let serialized = payload.to_string();

        assert_eq!(
            payload["resourceMetrics"][0]["resource"]["attributes"][0]["value"]["stringValue"],
            "fogline-demo"
        );
        let cov =
            find_metric(&payload, "fogline.repo.understanding_coverage").expect("coverage present");
        let dp = &cov["gauge"]["dataPoints"][0];
        assert_eq!(dp["timeUnixNano"].as_str(), Some("1762592000000000000"));
        assert!((dp["asDouble"].as_f64().expect("asDouble") - 0.0).abs() < f64::EPSILON);

        let crit_count = find_metric(&payload, "fogline.repo.critical_modules").expect("crit");
        assert_eq!(crit_count["gauge"]["dataPoints"][0]["asInt"].as_str(), Some("1"));
        let uncov =
            find_metric(&payload, "fogline.repo.uncovered_critical_modules").expect("uncov");
        assert_eq!(uncov["gauge"]["dataPoints"][0]["asInt"].as_str(), Some("1"));
        let commits = find_metric(&payload, "fogline.repo.commits_total").expect("commits");
        assert_eq!(commits["gauge"]["dataPoints"][0]["asInt"].as_str(), Some("17"));

        // Formula 6 debt for src/payments: 0.8 * (2 - 1) * (1 + 0.4) = 1.12; src/util: 0.0
        let total_debt =
            find_metric(&payload, "fogline.repo.comprehension_debt_total").expect("debt total");
        let debt_val = total_debt["gauge"]["dataPoints"][0]["asDouble"].as_f64().expect("debt");
        assert!((debt_val - 1.12).abs() < 1e-12);

        let mod_debt =
            find_metric(&payload, "fogline.module.comprehension_debt").expect("mod debt");
        let points = mod_debt["gauge"]["dataPoints"].as_array().expect("dps");
        assert_eq!(points.len(), 2);
        assert_eq!(points[0]["attributes"][0]["key"], "fogline.module.path");
        assert_eq!(points[0]["attributes"][0]["value"]["stringValue"], "src/payments");
        assert_eq!(points[0]["attributes"][1]["key"], "fogline.module.language");
        assert_eq!(points[0]["attributes"][1]["value"]["stringValue"], "rust");
        assert_eq!(points[0]["attributes"][2]["key"], "fogline.module.critical");
        assert_eq!(points[0]["attributes"][2]["value"]["boolValue"], true);

        for name in [
            "fogline.repo.ai_share",
            "fogline.repo.covered_critical_modules",
            "fogline.repo.total_modules",
            "fogline.module.criticality",
            "fogline.module.experts",
            "fogline.module.min_experts",
            "fogline.module.line_count",
        ] {
            assert!(find_metric(&payload, name).is_some(), "missing metric {name}");
        }

        // Audit entries are never exported in OTLP metrics.
        assert!(!serialized.contains("actor:deadbeef1234"));
        assert!(!serialized.contains("should never appear in otel"));

        // When critical_modules == 0, understanding_coverage is omitted.
        let no_crit =
            build_otlp_metrics_payload(&sample_report(false), "fogline-demo", 1_762_592_000);
        assert!(find_metric(&no_crit, "fogline.repo.understanding_coverage").is_none());
    }

    #[tokio::test]
    async fn exporter_posts_headers_redacts_secrets_checks_airgap_and_caps_response_size() {
        let secret = "super-secret-otlp-token-9876";
        let cfg = OtelConfig::new(
            "https://otel.example.com/v1/metrics",
            &[format!("Authorization=Bearer {secret}"), "X-Tenant-ID=acme-prod".to_string()],
            "fogline-demo",
            false,
        )
        .expect("config");

        let dbg = format!("{cfg:?}");
        assert!(!dbg.contains(secret), "Debug leaked token: {dbg}");
        assert!(!dbg.contains("acme-prod"), "Debug leaked header value: {dbg}");
        assert!(dbg.contains("[REDACTED]"));

        let transport = MockOtelTransport::ok(200, Vec::new(), "{}".to_string());
        let exporter = OtelExporter::new(cfg.clone(), transport.clone(), false);
        let payload =
            build_otlp_metrics_payload(&sample_report(true), "fogline-demo", 1_762_592_000);
        let status = exporter.export(&payload).await.expect("export ok");
        assert_eq!(status, 200);

        let reqs = transport.requests();
        assert_eq!(reqs.len(), 1);
        assert_eq!(reqs[0].method, HttpMethod::Post);
        assert_eq!(reqs[0].url, "https://otel.example.com/v1/metrics");
        assert!(
            reqs[0]
                .headers
                .iter()
                .any(|(k, v)| k == "Authorization" && v == &format!("Bearer {secret}"))
        );
        assert!(reqs[0].headers.iter().any(|(k, v)| k == "X-Tenant-ID" && v == "acme-prod"));
        assert!(reqs[0].body.as_deref().is_some_and(|b| b.contains("resourceMetrics")));

        // Transport error must redact header values.
        let failing =
            MockOtelTransport::err(&format!("failed sending Bearer {secret} to acme-prod"));
        let fail_exporter = OtelExporter::new(cfg.clone(), failing, false);
        let err = fail_exporter.export(&payload).await.expect_err("must fail");
        let msg = format!("{err:#}");
        assert!(!msg.contains(secret), "error leaked secret: {msg}");
        assert!(!msg.contains("acme-prod"), "error leaked header value: {msg}");
        assert!(msg.contains("[REDACTED]"));

        // Airgapped mode refuses public HTTPS before making any HTTP call.
        let never_called = MockOtelTransport::ok(200, Vec::new(), "{}".to_string());
        let airgap_exporter = OtelExporter::new(cfg, never_called.clone(), true);
        let airgap_err = airgap_exporter.export(&payload).await.expect_err("airgap must block");
        assert!(format!("{airgap_err:#}").contains("air-gapped"));
        assert_eq!(never_called.requests().len(), 0);

        // Oversized response body is rejected.
        let local_cfg =
            OtelConfig::new("http://localhost:4318/v1/metrics", &[], "fogline-demo", true)
                .expect("local cfg");
        let huge = MockOtelTransport::ok(200, Vec::new(), "x".repeat(MAX_OTLP_RESPONSE_BYTES + 1));
        let huge_exporter = OtelExporter::new(local_cfg.clone(), huge, true);
        let size_err = huge_exporter.export(&payload).await.expect_err("oversized must fail");
        assert!(format!("{size_err:#}").contains("exceeds maximum allowed size"));

        // Oversized Content-Length header is rejected.
        let huge_cl = MockOtelTransport::ok(
            200,
            vec![("Content-Length".to_string(), (MAX_OTLP_RESPONSE_BYTES + 10).to_string())],
            "{}".to_string(),
        );
        let cl_exporter = OtelExporter::new(local_cfg, huge_cl, true);
        let cl_err = cl_exporter.export(&payload).await.expect_err("oversized CL must fail");
        assert!(format!("{cl_err:#}").contains("exceeds maximum allowed size"));
    }

    #[test]
    fn parse_header_rejects_malformed_and_crlf() {
        assert_eq!(
            parse_header("X-API-Key = abc123 ").expect("valid"),
            ("X-API-Key".to_string(), "abc123".to_string())
        );
        assert!(parse_header("no-equals").is_err());
        assert!(parse_header("=val").is_err());
        assert!(parse_header("Bad Header=val").is_err());
        assert!(parse_header("X-Test=foo\r\nInjected: bar").is_err());
        assert!(is_sensitive_header_name("Authorization"));
        assert!(is_sensitive_header_name("x-api-key"));
        assert!(is_sensitive_header_name("X-OTLP-Token"));
        assert!(is_sensitive_header_name("X-Client-Secret"));
        assert!(!is_sensitive_header_name("X-Tenant-ID"));
    }
}
