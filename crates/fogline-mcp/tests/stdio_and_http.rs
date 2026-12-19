//! Integration tests for the rmcp-based MCP server over stdio (Claude Code handshake) and
//! Streamable HTTP with `HS256` OAuth bearer JWT authentication and RFC 9728 metadata (`P3-06`).

mod common;

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use common::{HttpReply, post, reply, run_stdio, tools_call_2026};
use fogline_core::policy::VisibilityLayer;
use fogline_core::{PolicyLayer, PolicySource, Preset, VisibilityLevel, resolve_policy};
use fogline_mcp::{
    DEFAULT_REQUIRED_SCOPE, HttpServerState, INITIALIZE_PROTOCOL_VERSION, JwtAudience,
    McpServerState, OAuthClaims, OAuthConfig, PROTOCOL_VERSION, serve_http, sign_hs256_jwt,
};
use fogline_store::{
    CommitRecord, ComprehensionScoreRecord, MemberConsent, MemberRecord, MemberRole, ModuleRecord,
    NewKnowledgeEntry, OrgEncryptionKey, RepoRecord, SqliteStore, ViewerContext,
};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::sync::oneshot;

const SECRET: &str = "test-oauth-hs256-secret-32-bytes-ok";
const ISSUER: &str = "https://auth.fogline.test";
const AUDIENCE: &str = "fogline-mcp-test";

fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(1_765_000_000, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

async fn seed_members_and_scores(store: &SqliteStore, repo_id: &str, pay_id: &str, auth_id: &str) {
    store
        .upsert_commit(&CommitRecord {
            repo_id: repo_id.to_string(),
            sha: "b".repeat(40),
            author_member_id: None,
            committed_at: now_secs(),
            ai_lines: 40,
            human_lines: 60,
            unknown_lines: 0,
            attribution_source: "git_ai".to_string(),
        })
        .await
        .expect("commit");
    for (id, name, role, consent) in [
        ("tara", "Tara Expert", MemberRole::Member, VisibilityLevel::Team),
        ("tom", "Tom Learner", MemberRole::Member, VisibilityLevel::Private),
    ] {
        store
            .upsert_member(&MemberRecord {
                id: id.to_string(),
                display_name: name.to_string(),
                role,
                email: format!("{id}@example.com"),
                identities_json: "{}".to_string(),
                consent: MemberConsent { max_visibility: consent, leaderboards_opt_in: false },
                timezone: "UTC".to_string(),
                working_week_json: "[]".to_string(),
            })
            .await
            .expect("member");
    }
    store
        .upsert_score(&ComprehensionScoreRecord {
            member_id: "tara".to_string(),
            module_id: pay_id.to_string(),
            score: 0.85,
            computed_at: now_secs(),
            signal_count: 6,
        })
        .await
        .expect("score tara");
    store
        .upsert_score(&ComprehensionScoreRecord {
            member_id: "tom".to_string(),
            module_id: auth_id.to_string(),
            score: 0.30,
            computed_at: now_secs(),
            signal_count: 2,
        })
        .await
        .expect("score tom");
}

async fn seeded_state(visibility: VisibilityLevel) -> McpServerState {
    let store = SqliteStore::open_in_memory().await.expect("open db");
    let key = OrgEncryptionKey::from_secret("knowledge-enc-secret").expect("enc key");
    let repo_id = store
        .upsert_repo(&RepoRecord {
            id: "repo:acme".to_string(),
            root_path: "/repos/acme".to_string(),
            name: "acme".to_string(),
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
            line_count: 500,
            fan_in: 4,
        })
        .await
        .expect("pay mod");
    let auth_id = store
        .upsert_module(&ModuleRecord {
            id: "mod:auth".to_string(),
            repo_id: repo_id.clone(),
            root_path: "src/auth".to_string(),
            name: "auth".to_string(),
            language: "rust".to_string(),
            criticality: 0.8,
            criticality_inputs_json: "{}".to_string(),
            line_count: 300,
            fan_in: 5,
        })
        .await
        .expect("auth mod");
    seed_members_and_scores(&store, &repo_id, &pay_id, &auth_id).await;
    store
        .record_knowledge(
            &NewKnowledgeEntry {
                id: "k:refund".to_string(),
                repo_id: repo_id.clone(),
                module_id: pay_id,
                member_id: "tara".to_string(),
                kind: "decision".to_string(),
                text: "Refund idempotency keys expire after 72h.".to_string(),
                visibility: VisibilityLevel::Team,
                created_at: now_secs(),
            },
            &key,
        )
        .await
        .expect("knowledge");

    let layer = PolicyLayer {
        visibility: Some(VisibilityLayer {
            individual: Some(visibility),
            require_consent: Some(true),
        }),
        ..PolicyLayer::default()
    };
    let policy = resolve_policy(Preset::Balanced, &[(PolicySource::Repo, layer)], None)
        .expect("resolve policy");
    McpServerState { store, repo_id, repo_root: None, policy, knowledge_key: key, llm: None }
}

fn token(
    sub: &str,
    role: &str,
    team: &[&str],
    scope: &str,
    exp_offset: i64,
    aud: &str,
    iss: &str,
) -> String {
    let claims = OAuthClaims {
        sub: sub.to_string(),
        role: role.to_string(),
        team: team.iter().map(|s| (*s).to_string()).collect(),
        scope: scope.to_string(),
        iss: iss.to_string(),
        aud: JwtAudience::One(aud.to_string()),
        exp: now_secs() + exp_offset,
        nbf: None,
    };
    sign_hs256_jwt(&claims, SECRET).expect("sign jwt")
}

fn init_request(version: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": version,
            "capabilities": {},
            "clientInfo": { "name": "fogline-test", "version": "0" }
        }
    })
}

fn tom_viewer() -> ViewerContext {
    ViewerContext {
        member_id: "tom".to_string(),
        role: MemberRole::Member,
        team_member_ids: BTreeSet::from(["tara".to_string(), "tom".to_string()]),
    }
}

#[tokio::test]
async fn stdio_full_claude_code_handshake_and_all_five_tools() {
    let state = seeded_state(VisibilityLevel::Team).await;
    let viewer = tom_viewer();

    let requests = [
        init_request(INITIALIZE_PROTOCOL_VERSION),
        json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
        json!({"jsonrpc":"2.0","id":2,"method":"ping"}),
        json!({"jsonrpc":"2.0","id":3,"method":"tools/list"}),
        json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"who_understands","arguments":{"path":"src/payments/refund.rs"}}}),
        json!({"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"module_brief","arguments":{"module":"src/payments"}}}),
        json!({"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"coverage_risk","arguments":{"diff":"diff --git a/src/payments/lib.rs b/src/payments/lib.rs\n+++ b/src/payments/lib.rs\n"}}}),
        json!({"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"my_learning_path","arguments":{}}}),
        json!({"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"search_knowledge","arguments":{"query":"idempotency"}}}),
        json!({"jsonrpc":"2.0","id":9,"method":"resources/list"}),
        json!({"jsonrpc":"2.0","id":10,"method":"resources/read","params":{"uri":"fogline://module/mod:pay"}}),
        json!({"jsonrpc":"2.0","id":11,"method":"resources/read","params":{"uri":"fogline://policy/resolved?path=src/payments/lib.rs"}}),
        json!({"jsonrpc":"2.0","id":12,"method":"prompts/list"}),
        json!({"jsonrpc":"2.0","id":13,"method":"prompts/get","params":{"name":"review-with-fogline","arguments":{"paths":"src/payments/lib.rs","pr":"#42"}}}),
        json!({"jsonrpc":"2.0","id":14,"method":"prompts/get","params":{"name":"onboard-me","arguments":{"focus":"src/auth"}}}),
        json!({"jsonrpc":"2.0","id":15,"method":"resources/templates/list"}),
        json!({"jsonrpc":"2.0","id":16,"method":"resources/read","params":{"uri":"fogline://nope/x"}}),
    ];
    let r = run_stdio(&state, &viewer, &requests).await;

    // 17 sent, 1 notification -> 16 responses.
    assert_eq!(r.len(), 16, "{r:?}");
    assert_eq!(r[&1]["result"]["protocolVersion"], INITIALIZE_PROTOCOL_VERSION);
    assert_eq!(r[&1]["result"]["serverInfo"]["name"], "fogline-mcp");
    assert!(r[&1]["result"]["capabilities"]["tools"].is_object());
    assert!(r[&1]["result"]["capabilities"]["resources"].is_object());
    assert!(r[&1]["result"]["capabilities"]["prompts"].is_object());
    assert_eq!(r[&2]["result"], json!({}));

    let tool_names: Vec<&str> = r[&3]["result"]["tools"]
        .as_array()
        .expect("tools array")
        .iter()
        .filter_map(|t| t["name"].as_str())
        .collect();
    assert_eq!(
        tool_names,
        vec![
            "who_understands",
            "module_brief",
            "coverage_risk",
            "my_learning_path",
            "search_knowledge",
            "teach_back",
            "record_decision",
            "team_health",
        ]
    );

    assert_eq!(r[&4]["result"]["structuredContent"]["experts"][0]["name"], "Tara Expert");
    assert_eq!(r[&4]["result"]["structuredContent"]["experts"][0]["confidence"], "high");
    assert_eq!(r[&5]["result"]["structuredContent"]["module"], "src/payments");
    assert_eq!(r[&5]["result"]["structuredContent"]["knowledge"].as_array().expect("k").len(), 1);
    assert_eq!(r[&6]["result"]["structuredContent"]["modules"][0]["coverage_risk"], true);
    assert_eq!(r[&7]["result"]["structuredContent"]["member_id"], "tom");
    // `src/auth` has 0/2 experts (higher debt: 2.24) so it ranks ahead of `src/payments` (1/2, debt: 1.26).
    assert_eq!(r[&7]["result"]["structuredContent"]["modules"][0]["module"], "src/auth");
    assert_eq!(r[&7]["result"]["structuredContent"]["modules"][1]["module"], "src/payments");
    assert_eq!(r[&8]["result"]["structuredContent"]["count"], 1);
    assert_eq!(r[&9]["result"]["resources"][0]["uri"], "fogline://policy/resolved?path=.");
    assert!(r[&10]["result"]["contents"][0]["text"].as_str().expect("mod").contains("payments"));
    assert!(r[&11]["result"]["contents"][0]["text"].as_str().expect("pol").contains("provenance"));
    assert_eq!(r[&12]["result"]["prompts"].as_array().expect("prompts").len(), 2);
    assert!(
        r[&13]["result"]["messages"][0]["content"]["text"]
            .as_str()
            .expect("p")
            .contains("coverage_risk")
    );
    assert!(
        r[&13]["result"]["messages"][0]["content"]["text"]
            .as_str()
            .expect("p")
            .contains("src/payments")
    );
    assert!(
        r[&14]["result"]["messages"][0]["content"]["text"]
            .as_str()
            .expect("p")
            .contains("my_learning_path")
    );
    assert!(
        r[&14]["result"]["messages"][0]["content"]["text"]
            .as_str()
            .expect("p")
            .contains("src/auth")
    );
    let templates: Vec<&str> = r[&15]["result"]["resourceTemplates"]
        .as_array()
        .expect("templates")
        .iter()
        .filter_map(|t| t["uriTemplate"].as_str())
        .collect();
    assert_eq!(templates, vec!["fogline://module/{id}", "fogline://policy/resolved?path={path}"]);
    assert!(r[&16]["error"]["message"].as_str().expect("err").contains("unknown resource"));
}

#[tokio::test]
async fn stdio_negotiates_protocol_versions_and_serves_2026_requests_without_handshake() {
    let state = seeded_state(VisibilityLevel::Team).await;
    let viewer = tom_viewer();

    // An older client keeps its revision.
    let r = run_stdio(&state, &viewer, &[init_request("2025-03-26")]).await;
    assert_eq!(r[&1]["result"]["protocolVersion"], "2025-03-26");

    // `2026-07-28` has no handshake, so `initialize` answers with the newest revision that has one.
    let r = run_stdio(&state, &viewer, &[init_request(PROTOCOL_VERSION)]).await;
    assert_eq!(r[&1]["result"]["protocolVersion"], INITIALIZE_PROTOCOL_VERSION);

    // A `2026-07-28` client skips the handshake and sends its version with every request.
    let r = run_stdio(&state, &viewer, &[tools_call_2026(7, "my_learning_path", &json!({}))]).await;
    assert_eq!(r[&7]["result"]["structuredContent"]["member_id"], "tom");

    // Without a handshake or `2026-07-28` metadata the request is refused, not served.
    let bare = json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"my_learning_path","arguments":{}}});
    let r = run_stdio(&state, &viewer, &[bare]).await;
    assert!(r[&3].get("result").is_none(), "{:?}", r[&3]);
    assert!(r[&3]["error"]["message"].as_str().expect("err").contains("_meta"), "{:?}", r[&3]);
}

async fn assert_oauth_rejections(client: &reqwest::Client, url: &str, init_req: &Value) {
    let reply = post(client, url, &[], init_req).await;
    assert_eq!(reply.status, 401);
    let www = reply.header("www-authenticate").expect("www-authenticate");
    assert!(www.contains("resource_metadata="), "header: {www}");

    let forged =
        format!("{}x", token("tom", "member", &["tom"], "mcp:read", 300, AUDIENCE, ISSUER));
    let expired = token("tom", "member", &["tom"], "mcp:read", -60, AUDIENCE, ISSUER);
    let wrong_aud = token("tom", "member", &["tom"], "mcp:read", 300, "other-aud", ISSUER);
    for bad in [forged, expired, wrong_aud] {
        let auth = format!("Bearer {bad}");
        let reply = post(client, url, &[("Authorization", &auth)], init_req).await;
        assert_eq!(reply.status, 401);
        assert!(reply.header("www-authenticate").expect("www").contains("invalid_token"));
    }

    let no_scope = token("tom", "member", &["tom"], "profile:read", 300, AUDIENCE, ISSUER);
    let auth = format!("Bearer {no_scope}");
    let reply = post(client, url, &[("Authorization", &auth)], init_req).await;
    assert_eq!(reply.status, 403);
    assert!(reply.header("www-authenticate").expect("www-auth").contains("insufficient_scope"));
}

fn session_headers<'a>(auth: &'a str, session_id: &'a str) -> [(&'a str, &'a str); 3] {
    [
        ("Authorization", auth),
        ("Mcp-Session-Id", session_id),
        ("MCP-Protocol-Version", INITIALIZE_PROTOCOL_VERSION),
    ]
}

#[tokio::test]
async fn streamable_http_enforces_oauth_metadata_sessions_and_sse() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let url = format!("http://{addr}/mcp");
    let mcp = seeded_state(VisibilityLevel::Team).await;
    let oauth = OAuthConfig {
        issuer: ISSUER.to_string(),
        audience: AUDIENCE.to_string(),
        resource_url: url.clone(),
        hs256_secret: SECRET.to_string(),
        required_scope: DEFAULT_REQUIRED_SCOPE.to_string(),
    };
    let state = Arc::new(HttpServerState::new(mcp, oauth).expect("http state"));
    let (tx, rx) = oneshot::channel();
    let task = tokio::spawn(async move { serve_http(listener, state, rx).await });
    let client = reqwest::Client::new();

    let meta_reply =
        reply(client.get(format!("http://{addr}/.well-known/oauth-protected-resource"))).await;
    assert_eq!(meta_reply.status, 200);
    let meta: Value = serde_json::from_str(&meta_reply.body).expect("metadata json");
    assert_eq!(meta["authorization_servers"][0], ISSUER);
    assert_eq!(meta["scopes_supported"][0], DEFAULT_REQUIRED_SCOPE);

    let init_req = init_request(INITIALIZE_PROTOCOL_VERSION);
    assert_oauth_rejections(&client, &url, &init_req).await;

    // A foreign browser origin is refused before anything else (DNS rebinding).
    let valid = token("tom", "member", &["tara", "tom"], "mcp:read", 300, AUDIENCE, ISSUER);
    let auth = format!("Bearer {valid}");
    let evil = post(
        &client,
        &url,
        &[("Authorization", &auth), ("Origin", "https://evil.example")],
        &init_req,
    )
    .await;
    assert_eq!(evil.status, 403);
    // So is a foreign `Host` (rmcp's allowed-hosts check).
    let rebound =
        post(&client, &url, &[("Authorization", &auth), ("Host", "evil.example")], &init_req).await;
    assert_eq!(rebound.status, 403, "{}", rebound.body);

    let init = post(&client, &url, &[("Authorization", &auth)], &init_req).await;
    assert_eq!(init.status, 200, "{}", init.body);
    let session_id = init.header("mcp-session-id").expect("Mcp-Session-Id");
    assert_eq!(init.jsonrpc()["result"]["protocolVersion"], INITIALIZE_PROTOCOL_VERSION);

    let initialized = json!({"jsonrpc":"2.0","method":"notifications/initialized"});
    let ack = post(&client, &url, &session_headers(&auth, &session_id), &initialized).await;
    assert_eq!(ack.status, 202, "{}", ack.body);

    let call_req = json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": { "name": "who_understands", "arguments": { "path": "src/payments" } }
    });
    let call = post(&client, &url, &session_headers(&auth, &session_id), &call_req).await;
    assert_eq!(call.status, 200, "{}", call.body);
    assert!(call.content_type().contains("text/event-stream"));
    assert_eq!(call.jsonrpc()["result"]["structuredContent"]["experts"][0]["name"], "Tara Expert");

    // A session belongs to the subject that opened it: another valid token can't ride on it.
    let otto =
        format!("Bearer {}", token("otto", "member", &["otto"], "mcp:read", 300, AUDIENCE, ISSUER));
    let hijack = post(&client, &url, &session_headers(&otto, &session_id), &call_req).await;
    assert_eq!(hijack.status, 404, "{}", hijack.body);
    let hijack_delete: HttpReply = reply(
        client.delete(&url).header("Authorization", &otto).header("Mcp-Session-Id", &session_id),
    )
    .await;
    assert_eq!(hijack_delete.status, 404);

    // Termination needs a token too, then the session is gone.
    let unauth_delete = reply(client.delete(&url).header("Mcp-Session-Id", &session_id)).await;
    assert_eq!(unauth_delete.status, 401);
    let del = reply(
        client.delete(&url).header("Authorization", &auth).header("Mcp-Session-Id", &session_id),
    )
    .await;
    assert_eq!(del.status, 202, "{}", del.body);
    let after = post(&client, &url, &session_headers(&auth, &session_id), &call_req).await;
    assert_eq!(after.status, 404);

    // A `2026-07-28` client needs no session: one stateless request, answered as JSON.
    let extra = common::headers_2026_tools_call("my_learning_path");
    let mut headers: Vec<(&str, &str)> = vec![("Authorization", auth.as_str())];
    headers.extend(extra.iter().map(|(k, v)| (*k, v.as_str())));
    let stateless =
        post(&client, &url, &headers, &tools_call_2026(3, "my_learning_path", &json!({}))).await;
    assert_eq!(stateless.status, 200, "{}", stateless.body);
    assert!(stateless.header("mcp-session-id").is_none());
    assert!(stateless.content_type().starts_with("application/json"));
    assert_eq!(stateless.jsonrpc()["result"]["structuredContent"]["member_id"], "tom");

    let _ = tx.send(());
    task.await.expect("join").expect("serve_http ok");
}
