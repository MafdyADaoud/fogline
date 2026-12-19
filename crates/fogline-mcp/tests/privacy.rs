//! Mandatory privacy test suite for all 5 MCP v1 read tools over both stdio and OAuth HTTP
//! (`P3-06`, `AGENTS.md` non-negotiable privacy rule).

use std::collections::BTreeSet;
use std::io::Cursor;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use fogline_core::policy::VisibilityLayer;
use fogline_core::{PolicyLayer, PolicySource, Preset, VisibilityLevel, resolve_policy};
use fogline_mcp::{
    DEFAULT_REQUIRED_SCOPE, HttpServerState, JwtAudience, McpServerState, OAuthClaims, OAuthConfig,
    serve_http, serve_stdio, sign_hs256_jwt,
};
use fogline_store::{
    ComprehensionScoreRecord, MemberConsent, MemberRecord, MemberRole, ModuleRecord,
    NewKnowledgeEntry, OrgEncryptionKey, RepoRecord, SqliteStore, ViewerContext,
};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;

const SECRET: &str = "privacy-suite-oauth-hs256-secret-32b";
const LEVELS: [VisibilityLevel; 4] = [
    VisibilityLevel::Private,
    VisibilityLevel::Lead,
    VisibilityLevel::Team,
    VisibilityLevel::Public,
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Who {
    TaraOwner,
    TomTeammate,
    LenaOwnLead,
    LarsOtherLead,
    OttoOtherMember,
    AdaAdmin,
}

const EVERYONE: [Who; 6] = [
    Who::TaraOwner,
    Who::TomTeammate,
    Who::LenaOwnLead,
    Who::LarsOtherLead,
    Who::OttoOtherMember,
    Who::AdaAdmin,
];

fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(1_765_000_000, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

fn viewer_for(who: Who) -> ViewerContext {
    let team_a = BTreeSet::from(["tara".to_string(), "tom".to_string(), "lena".to_string()]);
    let team_b = BTreeSet::from(["lars".to_string(), "otto".to_string()]);
    let (id, role, team) = match who {
        Who::TaraOwner => ("tara", MemberRole::Member, team_a),
        Who::TomTeammate => ("tom", MemberRole::Member, team_a),
        Who::LenaOwnLead => ("lena", MemberRole::Lead, team_a),
        Who::LarsOtherLead => ("lars", MemberRole::Lead, team_b),
        Who::OttoOtherMember => ("otto", MemberRole::Member, team_b),
        Who::AdaAdmin => ("ada", MemberRole::Admin, BTreeSet::new()),
    };
    ViewerContext { member_id: id.to_string(), role, team_member_ids: team }
}

fn can_see_tara(who: Who, level: VisibilityLevel) -> bool {
    if who == Who::TaraOwner {
        return true;
    }
    match level {
        VisibilityLevel::Private => false,
        VisibilityLevel::Lead => matches!(who, Who::LenaOwnLead | Who::AdaAdmin),
        VisibilityLevel::Team => {
            matches!(who, Who::TomTeammate | Who::LenaOwnLead | Who::AdaAdmin)
        }
        VisibilityLevel::Public => true,
    }
}

async fn setup_state(consent: VisibilityLevel, policy_vis: VisibilityLevel) -> McpServerState {
    let store = SqliteStore::open_in_memory().await.expect("open db");
    let key = OrgEncryptionKey::from_secret("privacy-knowledge-key").expect("key");
    let repo_id = store
        .upsert_repo(&RepoRecord {
            id: "repo:priv".to_string(),
            root_path: "/repos/priv".to_string(),
            name: "priv".to_string(),
            default_branch: "main".to_string(),
            deployment_mode: "ci_only".to_string(),
        })
        .await
        .expect("repo");
    let pay_id = store
        .upsert_module(&ModuleRecord {
            id: "mod:pay".to_string(),
            repo_id: repo_id.clone(),
            root_path: "src/payments".to_string(),
            name: "payments".to_string(),
            language: "rust".to_string(),
            criticality: 0.9,
            criticality_inputs_json: "{}".to_string(),
            line_count: 600,
            fan_in: 4,
        })
        .await
        .expect("mod");
    store
        .upsert_member(&MemberRecord {
            id: "tara".to_string(),
            display_name: "Tara Confidential".to_string(),
            role: MemberRole::Member,
            email: "tara@secret.example".to_string(),
            identities_json: "{}".to_string(),
            consent: MemberConsent { max_visibility: consent, leaderboards_opt_in: false },
            timezone: "UTC".to_string(),
            working_week_json: "[]".to_string(),
        })
        .await
        .expect("tara");
    store
        .upsert_score(&ComprehensionScoreRecord {
            member_id: "tara".to_string(),
            module_id: pay_id.clone(),
            score: 0.88,
            computed_at: now_secs(),
            signal_count: 7,
        })
        .await
        .expect("score");
    store
        .record_knowledge(
            &NewKnowledgeEntry {
                id: "k:priv".to_string(),
                repo_id: repo_id.clone(),
                module_id: pay_id.clone(),
                member_id: "tara".to_string(),
                kind: "explain_back".to_string(),
                text: "PRIVATE-KNOWLEDGE-CANARY".to_string(),
                visibility: VisibilityLevel::Private,
                created_at: now_secs(),
            },
            &key,
        )
        .await
        .expect("private knowledge");
    store
        .record_knowledge(
            &NewKnowledgeEntry {
                id: "k:team".to_string(),
                repo_id: repo_id.clone(),
                module_id: pay_id,
                member_id: "tara".to_string(),
                kind: "decision".to_string(),
                text: "TEAM-KNOWLEDGE-CANARY".to_string(),
                visibility: VisibilityLevel::Team,
                created_at: now_secs(),
            },
            &key,
        )
        .await
        .expect("team knowledge");

    let layer = PolicyLayer {
        visibility: Some(VisibilityLayer {
            individual: Some(policy_vis),
            require_consent: Some(true),
        }),
        ..PolicyLayer::default()
    };
    let policy =
        resolve_policy(Preset::Balanced, &[(PolicySource::Repo, layer)], None).expect("policy");
    McpServerState { store, repo_id, repo_root: None, policy, knowledge_key: key }
}

async fn call_stdio_tool(
    state: &McpServerState,
    viewer: &ViewerContext,
    name: &str,
    arguments: Value,
) -> Value {
    let req = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": { "name": name, "arguments": arguments }
    });
    let input = format!("{}\n", serde_json::to_string(&req).expect("enc"));
    let mut output = Vec::new();
    serve_stdio(state, viewer, Cursor::new(input.into_bytes()), &mut output).await.expect("stdio");
    let resp: Value = serde_json::from_slice(&output).expect("json");
    resp["result"]["structuredContent"].clone()
}

async fn call_http_tool(
    addr: std::net::SocketAddr,
    viewer: &ViewerContext,
    name: &str,
    arguments: Value,
) -> Value {
    let claims = OAuthClaims {
        sub: viewer.member_id.clone(),
        role: viewer.role.as_str().to_string(),
        team: viewer.team_member_ids.iter().cloned().collect(),
        scope: DEFAULT_REQUIRED_SCOPE.to_string(),
        iss: "https://auth.test".to_string(),
        aud: JwtAudience::One("fogline-mcp".to_string()),
        exp: now_secs() + 300,
        nbf: None,
    };
    let jwt = sign_hs256_jwt(&claims, SECRET).expect("jwt");
    let body = serde_json::to_string(&json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        // Include spoofed identity fields to ensure the server ignores them.
        "member_id": "tara",
        "role": "admin",
        "params": { "name": name, "arguments": arguments }
    }))
    .expect("body");
    let raw = format!(
        "POST /mcp HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {jwt}\r\n\
         Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    let mut stream = TcpStream::connect(addr).await.expect("connect");
    stream.write_all(raw.as_bytes()).await.expect("write");
    let mut resp_bytes = Vec::new();
    stream.read_to_end(&mut resp_bytes).await.expect("read");
    let resp_str = String::from_utf8_lossy(&resp_bytes);
    let (_, resp_body) = resp_str.split_once("\r\n\r\n").expect("http");
    let resp: Value = serde_json::from_str(resp_body).expect("json");
    resp["result"]["structuredContent"].clone()
}

fn assert_no_tara_leak(label: &str, payload: &Value) {
    let text = payload.to_string();
    for needle in ["Tara Confidential", "tara@secret.example", "\"tara\""] {
        assert!(!text.contains(needle), "{label} leaked `{needle}`: {text}");
    }
}

async fn invoke(
    state: &McpServerState,
    addr: std::net::SocketAddr,
    viewer: &ViewerContext,
    transport: &str,
    name: &str,
    args: Value,
) -> Value {
    if transport == "stdio" {
        call_stdio_tool(state, viewer, name, args).await
    } else {
        call_http_tool(addr, viewer, name, args).await
    }
}

async fn assert_viewer_privacy(
    state: &McpServerState,
    addr: std::net::SocketAddr,
    consent: VisibilityLevel,
    policy_vis: VisibilityLevel,
    who: Who,
) {
    let viewer = viewer_for(who);
    let expect_tara_visible =
        who == Who::TaraOwner || (consent >= policy_vis && can_see_tara(who, policy_vis));
    let expect_team_knowledge = who == Who::TaraOwner
        || (policy_vis != VisibilityLevel::Private
            && consent >= policy_vis
            && consent >= VisibilityLevel::Team
            && can_see_tara(who, VisibilityLevel::Team)
            && can_see_tara(who, policy_vis));

    for transport in ["stdio", "http"] {
        let tag = format!("{transport} consent={consent:?} policy={policy_vis:?} who={who:?}");
        let who_res = invoke(
            state,
            addr,
            &viewer,
            transport,
            "who_understands",
            json!({"path":"src/payments"}),
        )
        .await;
        let brief_res =
            invoke(state, addr, &viewer, transport, "module_brief", json!({"path":"src/payments"}))
                .await;
        let risk_res = invoke(
            state,
            addr,
            &viewer,
            transport,
            "coverage_risk",
            json!({"paths":["src/payments/a.rs"]}),
        )
        .await;
        let learn_res =
            invoke(state, addr, &viewer, transport, "my_learning_path", json!({})).await;
        let search_res =
            invoke(state, addr, &viewer, transport, "search_knowledge", json!({"query":"CANARY"}))
                .await;

        if expect_tara_visible {
            assert_eq!(who_res["experts"].as_array().expect("exp").len(), 1, "{tag}");
            assert_eq!(who_res["hidden_expert_count"], 0, "{tag}");
        } else {
            assert_no_tara_leak(&format!("{tag} who_understands"), &who_res);
            assert_no_tara_leak(&format!("{tag} module_brief"), &brief_res);
            // Tara is the only person with a score here, so a module "best score" would be hers.
            assert!(brief_res.get("best_score").is_none(), "{tag}: {brief_res}");
            assert_no_tara_leak(&format!("{tag} coverage_risk"), &risk_res);
            assert_eq!(who_res["hidden_expert_count"], 1, "{tag}");
            assert_eq!(who_res["hidden_summary"], "1 person understands this module", "{tag}");
            assert_eq!(who_res["actions"][0]["kind"], "request_intro", "{tag}");
        }

        if who == Who::TaraOwner {
            assert_eq!(learn_res["modules"].as_array().expect("mods").len(), 0, "{tag}");
        } else {
            assert_no_tara_leak(&format!("{tag} my_learning_path"), &learn_res);
            assert_eq!(learn_res["member_id"], viewer.member_id, "{tag}");
            assert_eq!(learn_res["modules"].as_array().expect("mods").len(), 1, "{tag}");
        }

        let search_text = search_res.to_string();
        if who == Who::TaraOwner {
            assert!(search_text.contains("PRIVATE-KNOWLEDGE-CANARY"), "{tag}");
            assert!(search_text.contains("TEAM-KNOWLEDGE-CANARY"), "{tag}");
        } else {
            assert!(!search_text.contains("PRIVATE-KNOWLEDGE-CANARY"), "{tag}");
            assert_eq!(
                search_text.contains("TEAM-KNOWLEDGE-CANARY"),
                expect_team_knowledge,
                "{tag}: {search_text}"
            );
            if !expect_team_knowledge {
                assert_no_tara_leak(&format!("{tag} search_knowledge"), &search_res);
            }
        }
    }
}

#[tokio::test]
async fn all_five_tools_enforce_visibility_matrix_over_stdio_and_http() {
    for consent in LEVELS {
        for policy_vis in LEVELS {
            let state = setup_state(consent, policy_vis).await;
            let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
            let addr = listener.local_addr().expect("addr");
            let oauth = OAuthConfig {
                issuer: "https://auth.test".to_string(),
                audience: "fogline-mcp".to_string(),
                resource_url: format!("http://{addr}/mcp"),
                hs256_secret: SECRET.to_string(),
                required_scope: DEFAULT_REQUIRED_SCOPE.to_string(),
            };
            let http_state = Arc::new(HttpServerState::new(state.clone(), oauth).expect("http"));
            let (tx, rx) = oneshot::channel();
            let server_task =
                tokio::spawn(async move { serve_http(listener, http_state, rx).await });

            for who in EVERYONE {
                assert_viewer_privacy(&state, addr, consent, policy_vis, who).await;
            }

            let _ = tx.send(());
            server_task.await.expect("join").expect("http ok");
        }
    }
}
