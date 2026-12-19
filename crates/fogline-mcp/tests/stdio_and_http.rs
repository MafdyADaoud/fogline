//! Integration tests for MCP `2025-03-26` over stdio (Claude Code handshake) and Streamable HTTP
//! with `HS256` OAuth bearer JWT authentication and RFC 9728 metadata (`P3-06`).

use std::collections::BTreeSet;
use std::io::Cursor;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use fogline_core::policy::VisibilityLayer;
use fogline_core::{PolicyLayer, PolicySource, Preset, VisibilityLevel, resolve_policy};
use fogline_mcp::{
    DEFAULT_REQUIRED_SCOPE, HttpServerState, JwtAudience, McpServerState, OAuthClaims, OAuthConfig,
    PROTOCOL_VERSION, serve_http, serve_stdio, sign_hs256_jwt,
};
use fogline_store::{
    CommitRecord, ComprehensionScoreRecord, MemberConsent, MemberRecord, MemberRole, ModuleRecord,
    NewKnowledgeEntry, OrgEncryptionKey, RepoRecord, SqliteStore, ViewerContext,
};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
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
    McpServerState { store, repo_id, repo_root: None, policy, knowledge_key: key }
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

async fn http_call(addr: std::net::SocketAddr, raw: &str) -> (u16, String, String) {
    let mut stream = TcpStream::connect(addr).await.expect("connect");
    stream.write_all(raw.as_bytes()).await.expect("write");
    let mut resp = Vec::new();
    stream.read_to_end(&mut resp).await.expect("read");
    let text = String::from_utf8_lossy(&resp).into_owned();
    let (head, body) = text.split_once("\r\n\r\n").expect("http framing");
    let status: u16 = head
        .lines()
        .next()
        .expect("status line")
        .split_whitespace()
        .nth(1)
        .expect("status code")
        .parse()
        .expect("u16 status");
    (status, head.to_string(), body.to_string())
}

fn post_mcp(addr: std::net::SocketAddr, headers: &[(&str, &str)], body: &Value) -> String {
    let body_str = serde_json::to_string(body).expect("json body");
    let mut req = format!(
        "POST /mcp HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n",
        body_str.len()
    );
    for (k, v) in headers {
        req.push_str(k);
        req.push_str(": ");
        req.push_str(v);
        req.push_str("\r\n");
    }
    req.push_str("\r\n");
    req.push_str(&body_str);
    req
}

fn header_value(head: &str, name: &str) -> Option<String> {
    let lower = name.to_ascii_lowercase();
    head.lines().find_map(|line| {
        let (k, v) = line.split_once(':')?;
        (k.trim().to_ascii_lowercase() == lower).then(|| v.trim().to_string())
    })
}

#[tokio::test]
async fn stdio_full_claude_code_handshake_and_all_five_tools() {
    let state = seeded_state(VisibilityLevel::Team).await;
    let viewer = ViewerContext {
        member_id: "tom".to_string(),
        role: MemberRole::Member,
        team_member_ids: BTreeSet::from(["tara".to_string(), "tom".to_string()]),
    };

    let requests = [
        json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":PROTOCOL_VERSION}}),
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
    ];
    let mut input = String::new();
    for req in &requests {
        input.push_str(&serde_json::to_string(req).expect("encode"));
        input.push('\n');
    }

    let mut output = Vec::new();
    serve_stdio(&state, &viewer, Cursor::new(input.into_bytes()), &mut output)
        .await
        .expect("serve_stdio");
    let out_str = String::from_utf8(output).expect("utf8");
    let lines: Vec<Value> =
        out_str.lines().map(|l| serde_json::from_str(l).expect("valid jsonrpc line")).collect();

    // 15 sent, 1 notification -> 14 responses.
    assert_eq!(lines.len(), 14);
    assert_eq!(lines[0]["result"]["protocolVersion"], PROTOCOL_VERSION);

    let tool_names: Vec<&str> = lines[2]["result"]["tools"]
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
        ]
    );

    assert_eq!(lines[3]["result"]["structuredContent"]["experts"][0]["name"], "Tara Expert");
    assert_eq!(lines[3]["result"]["structuredContent"]["experts"][0]["confidence"], "high");
    assert_eq!(lines[4]["result"]["structuredContent"]["module"], "src/payments");
    assert_eq!(
        lines[4]["result"]["structuredContent"]["knowledge"].as_array().expect("k").len(),
        1
    );
    assert_eq!(lines[5]["result"]["structuredContent"]["modules"][0]["coverage_risk"], true);
    assert_eq!(lines[6]["result"]["structuredContent"]["member_id"], "tom");
    // `src/auth` has 0/2 experts (higher debt: 2.24) so it ranks ahead of `src/payments` (1/2, debt: 1.26).
    assert_eq!(lines[6]["result"]["structuredContent"]["modules"][0]["module"], "src/auth");
    assert_eq!(lines[6]["result"]["structuredContent"]["modules"][1]["module"], "src/payments");
    assert_eq!(lines[7]["result"]["structuredContent"]["count"], 1);
    assert!(lines[9]["result"]["contents"][0]["text"].as_str().expect("mod").contains("payments"));
    assert!(
        lines[10]["result"]["contents"][0]["text"].as_str().expect("pol").contains("provenance")
    );
    assert!(
        lines[12]["result"]["messages"][0]["content"]["text"]
            .as_str()
            .expect("p")
            .contains("coverage_risk")
    );
    assert!(
        lines[13]["result"]["messages"][0]["content"]["text"]
            .as_str()
            .expect("p")
            .contains("my_learning_path")
    );
}

async fn assert_oauth_rejections(addr: std::net::SocketAddr, init_req: &Value) {
    let (status, head, _) = http_call(addr, &post_mcp(addr, &[], init_req)).await;
    assert_eq!(status, 401);
    let www = header_value(&head, "www-authenticate").expect("www-authenticate");
    assert!(www.contains("resource_metadata="), "header: {www}");

    let forged =
        format!("{}x", token("tom", "member", &["tom"], "mcp:read", 300, AUDIENCE, ISSUER));
    let expired = token("tom", "member", &["tom"], "mcp:read", -60, AUDIENCE, ISSUER);
    let wrong_aud = token("tom", "member", &["tom"], "mcp:read", 300, "other-aud", ISSUER);
    for bad in [forged, expired, wrong_aud] {
        let auth = format!("Bearer {bad}");
        let (st, _, _) =
            http_call(addr, &post_mcp(addr, &[("Authorization", &auth)], init_req)).await;
        assert_eq!(st, 401);
    }

    let no_scope = token("tom", "member", &["tom"], "profile:read", 300, AUDIENCE, ISSUER);
    let auth = format!("Bearer {no_scope}");
    let (status, head, _) =
        http_call(addr, &post_mcp(addr, &[("Authorization", &auth)], init_req)).await;
    assert_eq!(status, 403);
    assert!(
        header_value(&head, "www-authenticate").expect("www-auth").contains("insufficient_scope")
    );
}

#[tokio::test]
async fn streamable_http_enforces_oauth_metadata_sessions_and_sse() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let mcp = seeded_state(VisibilityLevel::Team).await;
    let oauth = OAuthConfig {
        issuer: ISSUER.to_string(),
        audience: AUDIENCE.to_string(),
        resource_url: format!("http://{addr}/mcp"),
        hs256_secret: SECRET.to_string(),
        required_scope: DEFAULT_REQUIRED_SCOPE.to_string(),
    };
    let state = Arc::new(HttpServerState::new(mcp, oauth).expect("http state"));
    let (tx, rx) = oneshot::channel();
    let task = tokio::spawn(async move { serve_http(listener, state, rx).await });

    let (status, _, body) = http_call(
        addr,
        &format!("GET /.well-known/oauth-protected-resource HTTP/1.1\r\nHost: {addr}\r\n\r\n"),
    )
    .await;
    assert_eq!(status, 200);
    let meta: Value = serde_json::from_str(&body).expect("metadata json");
    assert_eq!(meta["authorization_servers"][0], ISSUER);
    assert_eq!(meta["scopes_supported"][0], DEFAULT_REQUIRED_SCOPE);

    let init_req = json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":PROTOCOL_VERSION}});
    assert_oauth_rejections(addr, &init_req).await;

    let valid = token("tom", "member", &["tara", "tom"], "mcp:read", 300, AUDIENCE, ISSUER);
    let auth = format!("Bearer {valid}");
    let (status, head, body) =
        http_call(addr, &post_mcp(addr, &[("Authorization", &auth)], &init_req)).await;
    assert_eq!(status, 200);
    let session_id = header_value(&head, "mcp-session-id").expect("Mcp-Session-Id");
    let init_resp: Value = serde_json::from_str(&body).expect("init resp");
    assert_eq!(init_resp["result"]["protocolVersion"], PROTOCOL_VERSION);

    let call_req = json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": { "name": "who_understands", "arguments": { "path": "src/payments" } }
    });
    let (status, head, body) = http_call(
        addr,
        &post_mcp(
            addr,
            &[
                ("Authorization", &auth),
                ("Mcp-Session-Id", &session_id),
                ("Accept", "text/event-stream"),
            ],
            &call_req,
        ),
    )
    .await;
    assert_eq!(status, 200);
    assert!(header_value(&head, "content-type").expect("ct").contains("text/event-stream"));
    let data_json: Value =
        serde_json::from_str(body.trim_start_matches("event: message\ndata: ").trim())
            .expect("sse json");
    assert_eq!(data_json["result"]["structuredContent"]["experts"][0]["name"], "Tara Expert");

    let del = format!(
        "DELETE /mcp HTTP/1.1\r\nHost: {addr}\r\nAuthorization: {auth}\r\nMcp-Session-Id: {session_id}\r\n\r\n"
    );
    assert_eq!(http_call(addr, &del).await.0, 204);
    assert_eq!(
        http_call(
            addr,
            &post_mcp(
                addr,
                &[("Authorization", &auth), ("Mcp-Session-Id", &session_id)],
                &call_req
            ),
        )
        .await
        .0,
        404
    );

    let _ = tx.send(());
    task.await.expect("join").expect("serve_http ok");
}
