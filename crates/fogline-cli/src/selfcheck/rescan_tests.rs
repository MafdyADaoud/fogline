//! A rescan must keep self-check evidence, and a self-check recompute must decay history the
//! same way the scan does, so the two never overwrite each other with different numbers.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use fogline_core::{Policy, Preset, VisibilityLevel};
use fogline_flows::selfcheck::service::record_signals_and_recompute;
use fogline_store::{MemberRole, ScoreScope, SqliteStore, ViewerContext};

use crate::scan::{repo_id_for, run_scan_pipeline};

static NEXT_TEMP_ID: AtomicU64 = AtomicU64::new(0);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(name: &str) -> Self {
        let seq = NEXT_TEMP_ID.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir()
            .join(format!("fogline-rescan-{name}-{}-{seq}", std::process::id()));
        if dir.exists() {
            let _ = fs::remove_dir_all(&dir);
        }
        fs::create_dir_all(&dir).expect("mkdir temp");
        Self { path: dir }
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn git(dir: &Path, args: &[&str]) {
    let out = Command::new("git").arg("-C").arg(dir).args(args).output().expect("git");
    assert!(out.status.success(), "git {args:?}: {}", String::from_utf8_lossy(&out.stderr));
}

fn commit_as(dir: &Path, email: &str, days_ago: i64, body: &str) {
    fs::write(dir.join("src/pay/mod.rs"), body).expect("write module");
    git(dir, &["add", "-A"]);
    let date = format!("@{} +0000", now_secs() - days_ago * 86_400);
    let out = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(["-c", "user.name=Dev", "-c", &format!("user.email={email}")])
        .args(["commit", "-q", "-m", "c"])
        .env("GIT_AUTHOR_DATE", &date)
        .env("GIT_COMMITTER_DATE", &date)
        .output()
        .expect("git commit");
    assert!(out.status.success(), "commit: {}", String::from_utf8_lossy(&out.stderr));
}

/// Alice writes `src/pay`, then Bob rewrites part of it, so Alice's evidence has change decay.
fn alice_then_bob_repo() -> TempDir {
    let dir = TempDir::new("repo");
    git(&dir.path, &["init", "-q", "-b", "main"]);
    fs::create_dir_all(dir.path.join("src/pay")).expect("mkdir");
    commit_as(
        &dir.path,
        "alice@example.com",
        20,
        "pub fn a() -> u32 { 1 }\npub fn b() -> u32 { 2 }\npub fn c() -> u32 { 3 }\n\
         pub fn d() -> u32 { 4 }\n",
    );
    commit_as(
        &dir.path,
        "bob@example.com",
        10,
        "pub fn a() -> u32 { 1 }\npub fn b() -> u32 { 20 }\npub fn c() -> u32 { 3 }\n\
         pub fn d() -> u32 { 4 }\npub fn e() -> u32 { 5 }\n",
    );
    dir
}

fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

async fn own_score(store: &SqliteStore, repo_id: &str, member_id: &str) -> Option<f64> {
    let viewer = ViewerContext {
        member_id: member_id.to_string(),
        role: MemberRole::Member,
        team_member_ids: std::collections::BTreeSet::new(),
    };
    store
        .visible_scores(&viewer, &ScoreScope::Repo(repo_id.to_string()), VisibilityLevel::Private)
        .await
        .expect("scores")
        .into_iter()
        .find(|s| s.member_id == member_id && s.module_id.ends_with(":src/pay"))
        .map(|s| s.score)
}

#[test]
fn rescan_keeps_self_check_evidence_and_matches_the_recompute() {
    let repo = alice_then_bob_repo();
    let db_dir = TempDir::new("db");
    let db = db_dir.path.join("fogline.db");
    run_scan_pipeline(&repo.path, 0, Some(&db), true).expect("first scan");

    let canonical = repo.path.canonicalize().expect("canonical");
    let name = canonical.file_name().expect("name").to_string_lossy().into_owned();
    let repo_id = repo_id_for(&name, &canonical.to_string_lossy());
    let module_id = format!("mod:{repo_id}:src/pay");
    let alice = "member:alice@example.com";
    let carol = "member:carol@example.com";
    let policy = Policy::from_preset(Preset::Balanced);

    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("rt");
    let (history_only, after_check, carol_after_check) = rt.block_on(async {
        let store = SqliteStore::open_path(&db).await.expect("open db");
        let history_only = own_score(&store, &repo_id, alice).await.expect("alice scored");
        // Carol has no commits here: her only evidence is a self-check.
        store
            .upsert_member(&fogline_store::MemberRecord {
                id: carol.into(),
                display_name: "carol@example.com".into(),
                role: MemberRole::Member,
                email: "carol@example.com".into(),
                identities_json: "{}".into(),
                consent: fogline_store::MemberConsent::default(),
                timezone: "UTC".into(),
                working_week_json: "[]".into(),
            })
            .await
            .expect("carol");
        let now = now_secs();
        let alice_scores = record_signals_and_recompute(
            &store,
            &policy,
            "sc-alice",
            "pr-1",
            alice,
            std::slice::from_ref(&module_id),
            2,
            0.9,
            now,
        )
        .await
        .expect("alice self-check");
        let carol_scores = record_signals_and_recompute(
            &store,
            &policy,
            "sc-carol",
            "pr-1",
            carol,
            std::slice::from_ref(&module_id),
            2,
            0.8,
            now,
        )
        .await
        .expect("carol self-check");
        (history_only, alice_scores[0].1, carol_scores[0].1)
    });
    assert!(after_check > history_only, "self-check must add evidence");

    run_scan_pipeline(&repo.path, 0, Some(&db), true).expect("rescan");

    rt.block_on(async {
        let store = SqliteStore::open_path(&db).await.expect("reopen db");
        let alice_rescanned = own_score(&store, &repo_id, alice).await.expect("alice");
        let carol_rescanned = own_score(&store, &repo_id, carol).await.expect("carol");
        assert!(
            (alice_rescanned - after_check).abs() < 1e-6,
            "rescan changed Alice's score: self-check {after_check}, rescan {alice_rescanned}"
        );
        assert!(
            (carol_rescanned - carol_after_check).abs() < 1e-6,
            "rescan changed Carol's score: self-check {carol_after_check}, rescan {carol_rescanned}"
        );
        // Bob's later rewrite fades Alice's history, in the recompute as in the scan.
        let bob_churn =
            store.others_churn_since(&module_id, alice, 0).await.expect("churn after Alice");
        assert!(bob_churn > 0, "Bob's churn must be stored for change decay");
        let alice_churn = store
            .others_churn_since(&module_id, "member:bob@example.com", i64::MAX)
            .await
            .expect("churn after the end");
        assert_eq!(alice_churn, 0, "nothing changes after the last commit");
    });
}
