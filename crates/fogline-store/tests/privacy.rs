//! Runs the privacy suite against `SQLite`.

use fogline_store::SqliteStore;

async fn empty_store() -> SqliteStore {
    SqliteStore::open_in_memory().await.expect("open in-memory db")
}

fogline_store::privacy_suite!(empty_store);
