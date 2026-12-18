//! # fogline-parse
//!
//! Tree-sitter parsing across Rust, TypeScript/JavaScript, Python, C#, Go and Java:
//! AST symbol/import extraction, logical module boundary detection, and import fan-in.

mod error;
mod extract;
mod lang;
mod modules;
mod resolve;

pub use fogline_core as core;

pub use error::ParseError;
pub use extract::{ParsedFile, parse_source};
pub use lang::Language;
pub use modules::{ModuleInfo, scan_modules, scan_modules_from_files};
