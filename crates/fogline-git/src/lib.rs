//! # fogline-git
//!
//! Git history mining: history walk with `gix`, per-commit file stats, Git AI
//! notes reader (`refs/notes/ai`) and `Co-authored-by` AI trailer parser.

mod error;
mod notes;
mod trailers;
mod walk;

pub use fogline_core as core;

pub use error::GitError;
pub use notes::{FileLineRanges, GitAiNoteAdapter, LineAttribution, NoteAdapter};
pub use trailers::parse_ai_coauthor;
pub use walk::{
    AttributionSource, CommitStats, FileStat, WalkOptions, list_tracked_files, walk_history,
    walk_history_with_adapters, walk_range,
};
