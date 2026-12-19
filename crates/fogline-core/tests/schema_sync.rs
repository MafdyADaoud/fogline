//! Ensures committed JSON Schemas under `schemas/` stay in sync with `fogline_core`.

use std::fs;
use std::path::{Path, PathBuf};

use fogline_core::{org_floor_json_schema, policy_layer_json_schema};

fn schema_path(filename: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("..").join("..").join("schemas").join(filename)
}

fn render_schema(value: &impl serde::Serialize) -> String {
    let mut rendered = serde_json::to_string_pretty(value).expect("serialize JSON Schema");
    rendered.push('\n');
    rendered
}

fn assert_in_sync(filename: &str, expected: &str) {
    let actual = fs::read_to_string(schema_path(filename))
        .unwrap_or_else(|err| panic!("read schemas/{filename}: {err}"))
        .replace("\r\n", "\n");
    assert_eq!(
        actual, expected,
        "schemas/{filename} is out of date; regenerate with `cargo test -p fogline-core --test schema_sync -- --ignored`"
    );
}

#[test]
fn committed_json_schema_matches_rust_types() {
    assert_in_sync("fogline-policy.schema.json", &render_schema(&policy_layer_json_schema()));
    assert_in_sync("fogline-org-floor.schema.json", &render_schema(&org_floor_json_schema()));
}

#[test]
#[ignore = "run manually when policy types change to regenerate schemas/*.schema.json"]
fn regenerate_committed_json_schema() {
    for (filename, content) in [
        ("fogline-policy.schema.json", render_schema(&policy_layer_json_schema())),
        ("fogline-org-floor.schema.json", render_schema(&org_floor_json_schema())),
    ] {
        let path = schema_path(filename);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).expect("create schemas directory");
        }
        fs::write(path, content).unwrap_or_else(|err| panic!("write schemas/{filename}: {err}"));
    }
}
