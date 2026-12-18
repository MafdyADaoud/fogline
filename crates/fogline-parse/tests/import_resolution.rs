//! Tests for precise cross-module import resolution and git-tracked file scanning (#56).

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use fogline_parse::{ModuleInfo, scan_modules, scan_modules_from_files};

static NEXT_ID: AtomicU64 = AtomicU64::new(0);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(name: &str) -> Self {
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_nanos());
        let seq = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir()
            .join(format!("fogline-parse-res-{name}-{}-{nanos}-{seq}", std::process::id()));
        if dir.exists() {
            let _ = fs::remove_dir_all(&dir);
        }
        fs::create_dir_all(&dir).expect("create temp dir");
        Self { path: dir }
    }

    fn write(&self, rel: &str, content: &str) {
        let dest = self.path.join(rel);
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent).expect("create parent dirs");
        }
        fs::write(dest, content).expect("write file");
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn by_root(modules: &[ModuleInfo]) -> BTreeMap<&str, &ModuleInfo> {
    modules.iter().map(|m| (m.root_path.as_str(), m)).collect()
}

#[test]
fn core_module_is_not_matched_by_unrelated_substring_imports() {
    let dir = TempDir::new("core-no-substring");

    // Go: root go.mod with module path `github.com/acme/repo` and nested module `pkg/core`.
    dir.write("pkg/core/go.mod", "module github.com/acme/repo/pkg/core\n\ngo 1.23\n");
    dir.write("pkg/core/core.go", "package core\nfunc Id() string { return \"x\" }\n");
    dir.write("cmd/goapp/go.mod", "module github.com/acme/repo/cmd/goapp\n\ngo 1.23\n");
    dir.write(
        "cmd/goapp/main.go",
        "package main\nimport (\n\t\"github.com/other/encore/core\"\n\t\"github.com/acme/repo/pkg/coreutils\"\n)\nfunc main() {}\n",
    );

    // Java: `com.acme.core` must not match `com.acme.coreutils` or `org.thirdparty.underscore.Core`.
    dir.write(
        "services/core/src/main/java/com/acme/core/CoreService.java",
        "package com.acme.core;\npublic class CoreService {}\n",
    );
    dir.write(
        "services/app/src/main/java/com/acme/app/App.java",
        "package com.acme.app;\nimport com.acme.coreutils.Helper;\nimport org.thirdparty.underscore.Core;\npublic class App {}\n",
    );

    // C#: `Acme.Core` must not match `System.Core`, `Acme.CoreExtensions`, or `ThirdParty.Encore`.
    dir.write("dotnet/core/Core.csproj", "<Project />\n");
    dir.write("dotnet/core/CoreLib.cs", "namespace Acme.Core;\npublic class CoreLib {}\n");
    dir.write("dotnet/api/Api.csproj", "<Project />\n");
    dir.write(
        "dotnet/api/Program.cs",
        "using System.Core;\nusing Acme.CoreExtensions;\nusing ThirdParty.Encore;\nnamespace Acme.Api;\npublic class Program {}\n",
    );

    // TS/JS: `packages/core` must not match `@vendor/core` or `../core-utils/helper`.
    dir.write("packages/core/package.json", "{ \"name\": \"@acme/core\" }\n");
    dir.write("packages/core/src/index.ts", "export const core = 1;\n");
    dir.write("packages/core-utils/package.json", "{ \"name\": \"@acme/core-utils\" }\n");
    dir.write("packages/core-utils/src/helper.ts", "export const helper = 2;\n");
    dir.write("packages/web/package.json", "{ \"name\": \"@acme/web\" }\n");
    dir.write(
        "packages/web/src/app.ts",
        "import { x } from \"@vendor/core\";\nimport { y } from \"../../core-utils/src/helper\";\nexport function run() { return x + y; }\n",
    );

    let modules = scan_modules(&dir.path).expect("scan modules");
    let map = by_root(&modules);

    assert_eq!(map["pkg/core"].fan_in, 0, "Go core false positive: {:?}", map["pkg/core"]);
    assert_eq!(
        map["services/core"].fan_in, 0,
        "Java core false positive: {:?}",
        map["services/core"]
    );
    assert_eq!(map["dotnet/core"].fan_in, 0, "C# core false positive: {:?}", map["dotnet/core"]);
    assert_eq!(
        map["packages/core"].fan_in, 0,
        "TS core false positive: {:?}",
        map["packages/core"]
    );
    assert_eq!(
        map["packages/web"].depends_on,
        vec!["packages/core-utils"],
        "relative import should resolve strictly to core-utils"
    );
}

#[test]
fn precise_import_resolution_matches_go_java_csharp_and_ts_js() {
    let dir = TempDir::new("precise-positive");

    // Go: root `go.mod` and nested `go.mod`.
    dir.write("groot/go.mod", "module example.com/platform\n\ngo 1.23\n");
    dir.write("groot/groot.go", "package groot\nfunc Ping() {}\n");
    dir.write("groot/sub/go.mod", "module example.com/sub\n\ngo 1.23\n");
    dir.write(
        "groot/sub/main.go",
        "package main\nimport \"example.com/platform\"\nfunc main() { platform.Ping() }\n",
    );

    // Java: package declaration match.
    dir.write(
        "jcore/src/main/java/com/acme/billing/Ledger.java",
        "package com.acme.billing;\npublic class Ledger {}\n",
    );
    dir.write(
        "japp/src/main/java/com/acme/web/Handler.java",
        "package com.acme.web;\nimport com.acme.billing.Ledger;\npublic class Handler {}\n",
    );

    // C#: block namespace, file-scoped namespace, and alias using.
    dir.write("cs/auth/Auth.csproj", "<Project />\n");
    dir.write("cs/auth/Token.cs", "namespace Acme.Auth {\n  public class Token {}\n}\n");
    dir.write("cs/worker/Worker.csproj", "<Project />\n");
    dir.write(
        "cs/worker/Job.cs",
        "using AuthTok = Acme.Auth.Token;\nnamespace Acme.Worker;\npublic class Job {}\n",
    );

    // TS/JS: relative import with `.js` extension and bare workspace package import.
    dir.write("ts/core/package.json", "{ \"name\": \"@acme/ts-core\" }\n");
    dir.write("ts/core/src/client.ts", "export function connect() {}\n");
    dir.write("ts/rel/package.json", "{ \"name\": \"@acme/ts-rel\" }\n");
    dir.write("ts/rel/src/index.ts", "import { connect } from \"../../core/src/client.js\";\n");
    dir.write("ts/pkg/package.json", "{ \"name\": \"@acme/ts-pkg\" }\n");
    dir.write("ts/pkg/src/index.ts", "import { connect } from \"@acme/ts-core\";\n");

    let modules = scan_modules(&dir.path).expect("scan modules");
    let map = by_root(&modules);

    assert_eq!(map["groot"].imported_by, vec!["groot/sub"]);
    assert_eq!(map["jcore"].imported_by, vec!["japp"]);
    assert_eq!(map["cs/auth"].imported_by, vec!["cs/worker"]);
    assert_eq!(map["ts/core"].imported_by, vec!["ts/pkg", "ts/rel"]);
    assert_eq!(map["ts/core"].fan_in, 2);
}

#[test]
fn scan_modules_from_files_ignores_untracked_and_keeps_walk_fallback() {
    let dir = TempDir::new("tracked-only");
    dir.write("svc/Cargo.toml", "[package]\nname = \"svc\"\nversion = \"0.1.0\"\n");
    dir.write("svc/src/lib.rs", "pub fn live() {}\n");
    dir.write("scratch/Cargo.toml", "[package]\nname = \"scratch\"\nversion = \"0.1.0\"\n");
    dir.write("scratch/src/lib.rs", "pub fn experiment() {}\n");

    let tracked = ["svc/Cargo.toml", "svc/src/lib.rs", "deleted/src/lib.rs", "../escape.rs"];
    let tracked_modules = scan_modules_from_files(&dir.path, &tracked).expect("scan tracked");
    let tracked_roots: Vec<&str> = tracked_modules.iter().map(|m| m.root_path.as_str()).collect();
    assert_eq!(tracked_roots, vec!["svc"]);

    // Filesystem walk fallback still discovers both directories when no tracked list is supplied.
    let walked_modules = scan_modules(&dir.path).expect("scan walk fallback");
    let walked_roots: Vec<&str> = walked_modules.iter().map(|m| m.root_path.as_str()).collect();
    assert_eq!(walked_roots, vec!["scratch", "svc"]);
}
