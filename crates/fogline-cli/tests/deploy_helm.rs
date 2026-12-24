//! Integration tests for P5-01: Helm chart validation, Docker/Compose air-gap config,
//! privacy defaults, and end-to-end air-gapped CLI egress enforcement against a local mock
//! OpenAI-compatible/Ollama server.

use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};

use serde_yaml_ng::{Mapping, Value};

static NEXT_ID: AtomicU64 = AtomicU64::new(0);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(name: &str) -> Self {
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_nanos());
        let seq = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir()
            .join(format!("fogline-deploy-{name}-{}-{nanos}-{seq}", std::process::id()));
        if dir.exists() {
            let _ = fs::remove_dir_all(&dir);
        }
        fs::create_dir_all(&dir).expect("create temp dir");
        Self { path: dir }
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn fogline_bin() -> &'static Path {
    Path::new(env!("CARGO_BIN_EXE_fogline"))
}

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("..").join("..")
}

fn read_yaml(path: &Path) -> Value {
    let raw = fs::read_to_string(path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    serde_yaml_ng::from_str(&raw).unwrap_or_else(|e| panic!("parse YAML {}: {e}", path.display()))
}

fn run_git(repo: &Path, args: &[&str]) {
    let out = Command::new("git").arg("-C").arg(repo).args(args).output().expect("run git");
    assert!(
        out.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
}

fn init_diff_repo() -> TempDir {
    let repo = TempDir::new("airgap-repo");
    run_git(&repo.path, &["init", "-b", "main"]);
    run_git(&repo.path, &["config", "user.name", "Local Dev"]);
    run_git(&repo.path, &["config", "user.email", "dev@internal.local"]);

    let src = repo.path.join("src");
    fs::create_dir_all(&src).expect("create src");
    fs::write(src.join("lib.rs"), "pub fn fee(x: u64) -> u64 { x }\n").expect("write v1");
    run_git(&repo.path, &["add", "."]);
    run_git(&repo.path, &["commit", "-m", "initial"]);

    fs::write(src.join("lib.rs"), "pub fn fee(x: u64) -> u64 { x.saturating_mul(2) }\n")
        .expect("write v2");
    run_git(&repo.path, &["add", "."]);
    run_git(&repo.path, &["commit", "-m", "double fee"]);
    repo
}

/// Spawn a minimal loopback mock OpenAI-compatible/Ollama `/v1/chat/completions` server.
fn spawn_mock_ollama_server() -> (u16, Arc<AtomicUsize>, Arc<std::sync::Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback mock");
    let port = listener.local_addr().expect("mock local_addr").port();
    let hits = Arc::new(AtomicUsize::new(0));
    let auth_headers = Arc::new(std::sync::Mutex::new(Vec::new()));

    let hits_clone = Arc::clone(&hits);
    let auth_clone = Arc::clone(&auth_headers);
    thread::spawn(move || {
        while let Ok((mut stream, _)) = listener.accept() {
            let mut buf = vec![0_u8; 65_536];
            let n = stream.read(&mut buf).unwrap_or(0);
            if n == 0 {
                continue;
            }
            let req = String::from_utf8_lossy(&buf[..n]);
            let auth = req
                .lines()
                .find(|l| l.to_ascii_lowercase().starts_with("authorization:"))
                .unwrap_or("")
                .to_string();
            if let Ok(mut guard) = auth_clone.lock() {
                guard.push(auth);
            }
            hits_clone.fetch_add(1, Ordering::SeqCst);

            let content = serde_json::json!({
                "questions": [{
                    "question_type": "explain",
                    "prompt": "What happens when fee() overflows u64?",
                    "rubric": "Explains saturating multiplication behavior",
                    "expected_key_points": ["saturating_mul clamps at u64::MAX"]
                }]
            })
            .to_string();
            let body = serde_json::json!({
                "model": "qwen2.5-coder:7b",
                "choices": [{ "message": { "content": content } }],
                "usage": { "prompt_tokens": 120, "completion_tokens": 45 }
            })
            .to_string();
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = stream.write_all(resp.as_bytes());
            let _ = stream.flush();
        }
    });

    (port, hits, auth_headers)
}

#[test]
fn helm_chart_files_parse_and_preserve_privacy_and_hardening() {
    let chart_dir = repo_root().join("deploy/helm/fogline");
    let required = [
        "Chart.yaml",
        ".helmignore",
        "values.yaml",
        "values-airgapped.yaml",
        "templates/_helpers.tpl",
        "templates/deployment.yaml",
        "templates/service.yaml",
        "templates/configmap.yaml",
        "templates/secret.yaml",
        "templates/pvc.yaml",
        "templates/serviceaccount.yaml",
        "templates/networkpolicy.yaml",
        "templates/ingress.yaml",
        "templates/NOTES.txt",
    ];
    for rel in required {
        assert!(chart_dir.join(rel).is_file(), "missing Helm chart file: {rel}");
    }

    let chart = read_yaml(&chart_dir.join("Chart.yaml"));
    assert_eq!(chart["apiVersion"].as_str(), Some("v2"));
    assert_eq!(chart["name"].as_str(), Some("fogline"));
    // The chart deploys the image tagged with this release, so both versions move together.
    assert_eq!(chart["version"].as_str(), Some(env!("CARGO_PKG_VERSION")));
    assert_eq!(chart["appVersion"].as_str(), Some(env!("CARGO_PKG_VERSION")));

    let values = read_yaml(&chart_dir.join("values.yaml"));
    assert_eq!(values["policy"]["visibility"]["individual"].as_str(), Some("private"));
    assert_eq!(values["policy"]["visibility"]["require_consent"].as_bool(), Some(true));
    assert_eq!(values["policy"]["data"]["store_snippets"].as_bool(), Some(false));
    assert_eq!(values["podSecurityContext"]["runAsNonRoot"].as_bool(), Some(true));
    assert_eq!(values["securityContext"]["allowPrivilegeEscalation"].as_bool(), Some(false));
    assert_eq!(values["securityContext"]["readOnlyRootFilesystem"].as_bool(), Some(true));
    assert_eq!(values["securityContext"]["capabilities"]["drop"][0].as_str(), Some("ALL"));
    assert_eq!(values["networkPolicy"]["enabled"].as_bool(), Some(true));
    assert_eq!(values["serviceAccount"]["automount"].as_bool(), Some(false));

    let airgap = read_yaml(&chart_dir.join("values-airgapped.yaml"));
    assert_eq!(airgap["airGapped"]["enabled"].as_bool(), Some(true));
    assert_eq!(airgap["networkPolicy"]["enabled"].as_bool(), Some(true));
    assert_eq!(airgap["networkPolicy"]["airGapped"].as_bool(), Some(true));
    assert_eq!(airgap["llm"]["provider"].as_str(), Some("ollama"));
    assert_eq!(airgap["policy"]["visibility"]["individual"].as_str(), Some("private"));
    assert_eq!(airgap["policy"]["data"]["store_snippets"].as_bool(), Some(false));

    // Verify air-gapped NetworkPolicy branch has no outbound 0.0.0.0/0 or port 443 rule.
    let netpol = fs::read_to_string(chart_dir.join("templates/networkpolicy.yaml"))
        .expect("read networkpolicy.yaml");
    let (_, after_airgap_if) =
        netpol.split_once("if .Values.networkPolicy.airGapped").expect("airGapped branch");
    let (airgap_branch, _) = after_airgap_if.split_once("{{- else }}").expect("else branch");
    let airgap_code: String = airgap_branch
        .lines()
        .filter(|line| !line.trim_start().starts_with('#'))
        .collect::<Vec<_>>()
        .join("\n");
    assert!(!airgap_code.contains("0.0.0.0/0"), "air-gapped branch must not allow 0.0.0.0/0");
    assert!(!airgap_code.contains("port: 443"), "air-gapped branch must not allow port 443");

    // Verify the policy defaults from values.yaml pass `fogline policy validate`.
    let mut policy_map = values["policy"].as_mapping().expect("policy map").clone();
    let mut llm_map = Mapping::new();
    llm_map.insert(Value::String("provider".into()), values["llm"]["provider"].clone());
    llm_map.insert(Value::String("key_env".into()), values["secrets"]["llmKeySecretKey"].clone());
    llm_map.insert(Value::String("models".into()), values["llm"]["models"].clone());
    llm_map.insert(
        Value::String("monthly_budget_usd".into()),
        values["llm"]["monthlyBudgetUsd"].clone(),
    );
    policy_map.insert(Value::String("llm".into()), Value::Mapping(llm_map));

    let tmp = TempDir::new("helm-policy");
    let policy_path = tmp.path.join(".fogline.yml");
    fs::write(&policy_path, serde_yaml_ng::to_string(&policy_map).expect("serialize policy"))
        .expect("write policy");

    let out = Command::new(fogline_bin())
        .args(["policy", "validate", "--file"])
        .arg(&policy_path)
        .output()
        .expect("run fogline policy validate");
    assert!(
        out.status.success(),
        "Helm policy defaults must validate: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("visibility=Private"));
}

#[test]
fn docker_and_compose_airgapped_configs_are_valid() {
    let root = repo_root();
    let dockerfile = fs::read_to_string(root.join("deploy/docker/Dockerfile")).expect("Dockerfile");
    assert!(dockerfile.contains("FROM rust:1.95"), "Dockerfile should use Rust 1.95 builder");
    assert!(dockerfile.contains("USER 65532:65532"), "Dockerfile should run as non-root UID 65532");

    let compose = read_yaml(&root.join("deploy/docker/docker-compose.airgapped.yml"));
    assert_eq!(compose["networks"]["fogline-airgapped"]["internal"].as_bool(), Some(true));
    assert_eq!(
        compose["services"]["fogline"]["environment"]["FOGLINE_AIRGAPPED"].as_str(),
        Some("1")
    );
    assert_eq!(compose["services"]["fogline"]["read_only"].as_bool(), Some(true));

    let guide = fs::read_to_string(root.join("docs/SELF_HOSTED.md")).expect("docs/SELF_HOSTED.md");
    assert!(guide.contains("values-airgapped.yaml"));
    assert!(guide.contains("FOGLINE_AIRGAPPED"));
    assert!(guide.contains("visibility.individual: private"));
}

#[test]
fn airgapped_cli_blocks_cloud_providers_and_works_against_local_ollama_without_api_key() {
    let repo = init_diff_repo();
    let (port, hits, auth_headers) = spawn_mock_ollama_server();

    // 1. Anthropic default endpoint blocked with zero requests.
    let anthropic_policy = repo.path.join("anthropic.yml");
    fs::write(
        &anthropic_policy,
        "version: 1\npreset: balanced\nllm:\n  provider: anthropic\n  key_env: FOGLINE_LLM_KEY\nselfcheck:\n  questions: 1\n",
    )
    .expect("write anthropic policy");
    let out = Command::new(fogline_bin())
        .args(["check", "--link-only", "--policy"])
        .arg(&anthropic_policy)
        .arg(&repo.path)
        .env("FOGLINE_AIRGAPPED", "1")
        .env("FOGLINE_SELFCHECK_SECRET", "test-secret-for-airgap-e2e")
        .env_remove("FOGLINE_LLM_KEY")
        .env_remove("FOGLINE_LLM_BASE_URL")
        .output()
        .expect("run fogline check anthropic");
    assert!(!out.status.success(), "air-gapped anthropic call must fail");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("air-gapped"), "unexpected stderr: {stderr}");
    assert_eq!(hits.load(Ordering::SeqCst), 0);

    // 2. OpenAI cloud endpoint blocked with zero requests.
    let openai_policy = repo.path.join("openai.yml");
    fs::write(
        &openai_policy,
        "version: 1\npreset: balanced\nllm:\n  provider: openai\n  key_env: FOGLINE_LLM_KEY\nselfcheck:\n  questions: 1\n",
    )
    .expect("write openai policy");
    let out = Command::new(fogline_bin())
        .args(["check", "--link-only", "--policy"])
        .arg(&openai_policy)
        .args(["--llm-base-url", "https://api.openai.com/v1"])
        .arg(&repo.path)
        .env("FOGLINE_AIRGAPPED", "1")
        .env("FOGLINE_SELFCHECK_SECRET", "test-secret-for-airgap-e2e")
        .env_remove("FOGLINE_LLM_KEY")
        .env_remove("FOGLINE_LLM_BASE_URL")
        .output()
        .expect("run fogline check openai cloud");
    assert!(!out.status.success(), "air-gapped openai cloud call must fail");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("air-gapped"), "unexpected stderr: {stderr}");
    assert_eq!(hits.load(Ordering::SeqCst), 0);

    // 3. Local Ollama via FOGLINE_LLM_BASE_URL succeeds with no API key.
    let ollama_policy = repo.path.join("ollama.yml");
    fs::write(
        &ollama_policy,
        "version: 1\npreset: balanced\nllm:\n  provider: ollama\n  key_env: FOGLINE_LLM_KEY\nselfcheck:\n  questions: 1\n",
    )
    .expect("write ollama policy");
    let mock_url = format!("http://127.0.0.1:{port}/v1");
    let out = Command::new(fogline_bin())
        .args(["check", "--link-only", "--policy"])
        .arg(&ollama_policy)
        .arg(&repo.path)
        .env("FOGLINE_AIRGAPPED", "1")
        .env("FOGLINE_LLM_BASE_URL", &mock_url)
        .env("FOGLINE_SELFCHECK_SECRET", "test-secret-for-airgap-e2e")
        .env_remove("FOGLINE_LLM_KEY")
        .output()
        .expect("run fogline check local ollama");
    assert!(
        out.status.success(),
        "air-gapped local ollama should succeed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("http://127.0.0.1:"), "expected signed link in stdout: {stdout}");
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    // 4. Local OpenAI-compatible server (e.g. vLLM) in air-gapped mode works without API key.
    let out = Command::new(fogline_bin())
        .args(["check", "--link-only", "--policy"])
        .arg(&openai_policy)
        .args(["--llm-base-url", &mock_url])
        .arg(&repo.path)
        .env("FOGLINE_AIRGAPPED", "1")
        .env("FOGLINE_SELFCHECK_SECRET", "test-secret-for-airgap-e2e")
        .env_remove("FOGLINE_LLM_KEY")
        .env_remove("FOGLINE_LLM_BASE_URL")
        .output()
        .expect("run fogline check local openai-compatible");
    assert!(
        out.status.success(),
        "air-gapped local openai-compatible should succeed without key: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(hits.load(Ordering::SeqCst), 2);
    let headers = auth_headers.lock().expect("lock headers");
    assert!(headers.iter().all(String::is_empty), "no Authorization header expected: {headers:?}");
}
