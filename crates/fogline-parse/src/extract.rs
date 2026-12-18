//! AST-based symbol and import extraction via `tree-sitter`.

use std::collections::BTreeSet;
use std::path::Path;

use serde::{Deserialize, Serialize};
use tree_sitter::{Node, Parser};

use crate::error::ParseError;
use crate::lang::Language;

/// Extracted structural information for a single source file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParsedFile {
    /// Repository-relative path using forward slashes.
    pub path: String,
    /// Detected source language.
    pub language: Language,
    /// Total line count of the file.
    pub line_count: u64,
    /// Top-level or member symbols declared in the file.
    pub symbols: Vec<String>,
    /// Raw import / dependency specifiers extracted from the AST.
    pub imports: Vec<String>,
    /// Declared package or namespace names (Java `package`, C# `namespace`).
    #[serde(default)]
    pub namespaces: Vec<String>,
}

/// Parse `source` as `language` and extract line count, symbols, and imports.
///
/// # Errors
///
/// Returns [`ParseError::LanguageInit`] if `tree-sitter` rejects the grammar or
/// [`ParseError::ParseFailed`] if parsing returns no syntax tree.
pub fn parse_source(
    path: &str,
    language: Language,
    source: &str,
) -> Result<ParsedFile, ParseError> {
    let mut parser = Parser::new();
    let ts_lang = language.tree_sitter_language(Path::new(path));
    parser.set_language(&ts_lang).map_err(|e| ParseError::LanguageInit {
        language: language.as_str(),
        detail: e.to_string(),
    })?;

    let tree = parser.parse(source, None).ok_or_else(|| ParseError::ParseFailed {
        path: path.to_string(),
        language: language.as_str(),
    })?;

    let bytes = source.as_bytes();
    let mut symbols = BTreeSet::new();
    let mut imports = BTreeSet::new();
    let mut namespaces = BTreeSet::new();
    collect_node(tree.root_node(), bytes, language, &mut symbols, &mut imports, &mut namespaces);

    Ok(ParsedFile {
        path: path.to_string(),
        language,
        line_count: count_lines(source),
        symbols: symbols.into_iter().collect(),
        imports: imports.into_iter().collect(),
        namespaces: namespaces.into_iter().collect(),
    })
}

fn count_lines(source: &str) -> u64 {
    if source.is_empty() {
        return 0;
    }
    #[allow(clippy::cast_possible_truncation)]
    let count = source.lines().count() as u64;
    count
}

fn node_text<'a>(node: Node<'_>, bytes: &'a [u8]) -> &'a str {
    node.utf8_text(bytes).unwrap_or("")
}

fn unquote(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.len() >= 2
        && ((trimmed.starts_with('"') && trimmed.ends_with('"'))
            || (trimmed.starts_with('\'') && trimmed.ends_with('\''))
            || (trimmed.starts_with('`') && trimmed.ends_with('`')))
    {
        return trimmed[1..trimmed.len() - 1].to_string();
    }
    trimmed.to_string()
}

fn push_name_field(node: Node<'_>, bytes: &[u8], symbols: &mut BTreeSet<String>) {
    if let Some(name_node) = node.child_by_field_name("name") {
        let name = node_text(name_node, bytes).trim();
        if !name.is_empty() {
            symbols.insert(name.to_string());
        }
    }
}

fn collect_node(
    node: Node<'_>,
    bytes: &[u8],
    language: Language,
    symbols: &mut BTreeSet<String>,
    imports: &mut BTreeSet<String>,
    namespaces: &mut BTreeSet<String>,
) {
    // Iterative pre-order walk: deeply nested ASTs (minified or generated code) would overflow
    // the stack with recursion.
    let mut stack = vec![node];
    while let Some(current) = stack.pop() {
        match language {
            Language::Rust => visit_rust(current, bytes, symbols, imports),
            Language::TypeScript | Language::JavaScript => {
                visit_js_ts(current, bytes, symbols, imports);
            }
            Language::Python => visit_python(current, bytes, symbols, imports),
            Language::Go => visit_go(current, bytes, symbols, imports),
            Language::Java => visit_java(current, bytes, symbols, imports, namespaces),
            Language::CSharp => visit_csharp(current, bytes, symbols, imports, namespaces),
        }
        let mut cursor = current.walk();
        let children: Vec<Node<'_>> = current.children(&mut cursor).collect();
        stack.extend(children.into_iter().rev());
    }
}

fn visit_rust(
    node: Node<'_>,
    bytes: &[u8],
    symbols: &mut BTreeSet<String>,
    imports: &mut BTreeSet<String>,
) {
    match node.kind() {
        "function_item" | "struct_item" | "enum_item" | "trait_item" => {
            push_name_field(node, bytes, symbols);
        }
        "use_declaration" => {
            if let Some(arg) = node.child_by_field_name("argument") {
                let text = node_text(arg, bytes).trim();
                if !text.is_empty() {
                    imports.insert(text.to_string());
                }
            }
        }
        _ => {}
    }
}

fn visit_js_ts(
    node: Node<'_>,
    bytes: &[u8],
    symbols: &mut BTreeSet<String>,
    imports: &mut BTreeSet<String>,
) {
    match node.kind() {
        "function_declaration"
        | "class_declaration"
        | "interface_declaration"
        | "type_alias_declaration"
        | "method_definition" => push_name_field(node, bytes, symbols),
        "import_statement" | "export_statement" => {
            if let Some(src) = node.child_by_field_name("source") {
                let spec = unquote(node_text(src, bytes));
                if !spec.is_empty() {
                    imports.insert(spec);
                }
            }
        }
        "call_expression" => {
            if let Some(func) = node.child_by_field_name("function")
                && node_text(func, bytes).trim() == "require"
                && let Some(args) = node.child_by_field_name("arguments")
            {
                let mut cursor = args.walk();
                for arg in args.named_children(&mut cursor) {
                    if arg.kind() == "string" {
                        let spec = unquote(node_text(arg, bytes));
                        if !spec.is_empty() {
                            imports.insert(spec);
                        }
                        break;
                    }
                }
            }
        }
        _ => {}
    }
}

fn visit_python(
    node: Node<'_>,
    bytes: &[u8],
    symbols: &mut BTreeSet<String>,
    imports: &mut BTreeSet<String>,
) {
    match node.kind() {
        "function_definition" | "class_definition" => push_name_field(node, bytes, symbols),
        "import_statement" => {
            let mut cursor = node.walk();
            for child in node.children_by_field_name("name", &mut cursor) {
                let target = child.child_by_field_name("name").unwrap_or(child);
                let name = node_text(target, bytes).trim();
                if !name.is_empty() {
                    imports.insert(name.to_string());
                }
            }
        }
        "import_from_statement" => {
            if let Some(module) = node.child_by_field_name("module_name") {
                let text = node_text(module, bytes).trim();
                if !text.is_empty() {
                    imports.insert(text.to_string());
                }
            }
        }
        _ => {}
    }
}

fn visit_go(
    node: Node<'_>,
    bytes: &[u8],
    symbols: &mut BTreeSet<String>,
    imports: &mut BTreeSet<String>,
) {
    match node.kind() {
        "function_declaration" | "method_declaration" | "type_spec" => {
            push_name_field(node, bytes, symbols);
        }
        "import_spec" => {
            if let Some(path) = node.child_by_field_name("path") {
                let spec = unquote(node_text(path, bytes));
                if !spec.is_empty() {
                    imports.insert(spec);
                }
            }
        }
        _ => {}
    }
}

fn strip_import_stmt<'a>(raw: &'a str, keyword: &str) -> &'a str {
    raw.trim()
        .strip_prefix(keyword)
        .map(str::trim)
        .map(|s| s.strip_prefix("static").map_or(s, str::trim))
        .map_or("", |s| s.strip_suffix(';').map_or(s, str::trim))
}

fn visit_java(
    node: Node<'_>,
    bytes: &[u8],
    symbols: &mut BTreeSet<String>,
    imports: &mut BTreeSet<String>,
    namespaces: &mut BTreeSet<String>,
) {
    match node.kind() {
        "class_declaration"
        | "interface_declaration"
        | "enum_declaration"
        | "record_declaration"
        | "method_declaration" => push_name_field(node, bytes, symbols),
        "package_declaration" => {
            let text = strip_import_stmt(node_text(node, bytes), "package");
            if !text.is_empty() {
                namespaces.insert(text.to_string());
            }
        }
        "import_declaration" => {
            let text = strip_import_stmt(node_text(node, bytes), "import");
            if !text.is_empty() {
                imports.insert(text.to_string());
            }
        }
        _ => {}
    }
}

fn visit_csharp(
    node: Node<'_>,
    bytes: &[u8],
    symbols: &mut BTreeSet<String>,
    imports: &mut BTreeSet<String>,
    namespaces: &mut BTreeSet<String>,
) {
    match node.kind() {
        "class_declaration"
        | "interface_declaration"
        | "struct_declaration"
        | "record_declaration"
        | "enum_declaration"
        | "method_declaration" => push_name_field(node, bytes, symbols),
        "namespace_declaration" | "file_scoped_namespace_declaration" => {
            if let Some(name_node) = node.child_by_field_name("name") {
                let name = node_text(name_node, bytes).trim();
                if !name.is_empty() {
                    namespaces.insert(name.to_string());
                }
            }
        }
        "using_directive" => {
            let trimmed = node_text(node, bytes).trim();
            let raw = trimmed.strip_prefix("global").map_or(trimmed, str::trim);
            let spec = strip_import_stmt(raw, "using");
            // Unwrap alias directives (`using Foo = Acme.Bar;`) to their target namespace/type.
            let target = spec.split_once('=').map_or(spec, |(_, rhs)| rhs.trim());
            if !target.is_empty() {
                imports.insert(target.to_string());
            }
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_symbols_and_imports_across_all_seven_languages() {
        let rust = parse_source(
            "src/lib.rs",
            Language::Rust,
            "use crate::payments::charge;\npub fn checkout() {}\npub struct Order {}\n",
        )
        .expect("parse rust");
        assert_eq!(rust.symbols, vec!["Order", "checkout"]);
        assert_eq!(rust.imports, vec!["crate::payments::charge"]);

        let ts = parse_source(
            "src/index.ts",
            Language::TypeScript,
            "import type { User } from \"./types\";\nexport function formatUser(u: User) {}\n",
        )
        .expect("parse ts");
        assert_eq!(ts.symbols, vec!["formatUser"]);
        assert_eq!(ts.imports, vec!["./types"]);

        let js = parse_source(
            "src/app.js",
            Language::JavaScript,
            "const helper = require(\"./helper\");\nfunction run() {}\n",
        )
        .expect("parse js");
        assert_eq!(js.symbols, vec!["run"]);
        assert_eq!(js.imports, vec!["./helper"]);

        let py = parse_source(
            "ml/model.py",
            Language::Python,
            "import math\nfrom .features import normalize\ndef score_item():\n    return 1\n",
        )
        .expect("parse python");
        assert_eq!(py.symbols, vec!["score_item"]);
        assert_eq!(py.imports, vec![".features", "math"]);

        let go = parse_source(
            "cmd/main.go",
            Language::Go,
            "package main\nimport \"fmt\"\ntype Config struct{}\nfunc main() { fmt.Println() }\n",
        )
        .expect("parse go");
        assert_eq!(go.symbols, vec!["Config", "main"]);
        assert_eq!(go.imports, vec!["fmt"]);

        let java = parse_source(
            "Ledger.java",
            Language::Java,
            "package com.acme;\nimport java.util.List;\npublic class Ledger { public static long balance() { return 0; } }\n",
        )
        .expect("parse java");
        assert_eq!(java.symbols, vec!["Ledger", "balance"]);
        assert_eq!(java.imports, vec!["java.util.List"]);
        assert_eq!(java.namespaces, vec!["com.acme"]);

        let cs = parse_source(
            "Notifier.cs",
            Language::CSharp,
            "using System;\nusing Alias = Acme.Core;\nnamespace Notify;\npublic class Notifier { public void Send() {} }\n",
        )
        .expect("parse csharp");
        assert_eq!(cs.symbols, vec!["Notifier", "Send"]);
        assert_eq!(cs.imports, vec!["Acme.Core", "System"]);
        assert_eq!(cs.namespaces, vec!["Notify"]);

        let cs_block = parse_source(
            "Block.cs",
            Language::CSharp,
            "namespace Acme.Services {\n  public class Worker {}\n}\n",
        )
        .expect("parse csharp block ns");
        assert_eq!(cs_block.namespaces, vec!["Acme.Services"]);
    }

    #[test]
    fn deeply_nested_source_does_not_overflow_the_stack() {
        let depth = 50_000;
        let src = format!("const x = {}1{};\n", "(".repeat(depth), ")".repeat(depth));
        let parsed = parse_source("deep.js", Language::JavaScript, &src).expect("parse deep js");
        assert!(parsed.symbols.len() <= 1);
    }
}
