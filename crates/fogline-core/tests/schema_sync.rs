//! Ensures `schemas/fogline-policy.schema.json` stays in sync with `fogline_core::policy_layer_json_schema()`.

use std::fs;
use std::path::{Path, PathBuf};

use fogline_core::policy_layer_json_schema;

fn schema_path() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("schemas")
        .join("fogline-policy.schema.json")
}

fn render_schema() -> String {
    let mut rendered =
        serde_json::to_string_pretty(&policy_layer_json_schema()).expect("serialize JSON Schema");
    rendered.push('\n');
    rendered
}

#[test]
fn committed_json_schema_matches_rust_types() {
    let expected = render_schema();
    let actual = fs::read_to_string(schema_path())
        .expect("read schemas/fogline-policy.schema.json")
        .replace("\r\n", "\n");
    assert_eq!(
        actual, expected,
        "schemas/fogline-policy.schema.json is out of date; regenerate with `cargo test -p fogline-core --test schema_sync -- --ignored`"
    );
}

#[test]
#[ignore = "run manually when policy types change to regenerate schemas/fogline-policy.schema.json"]
fn regenerate_committed_json_schema() {
    let path = schema_path();
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create schemas directory");
    }
    fs::write(path, render_schema()).expect("write schemas/fogline-policy.schema.json");
}
