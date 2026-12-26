# fogline-store

Local SQLite storage for [Fogline](https://github.com/fogline-dev/fogline) scans. Writes are idempotent, each scan is written in one transaction, and individual scores are only read back through privacy-checked queries.

Other databases can implement the `Store` trait. They must filter with the visibility functions this crate exports and pass its privacy tests, enabled by the `privacy-suite` feature.

This crate is a building block of the `fogline` command line ([`fogline`](https://crates.io/crates/fogline)). Its API is not stable before 1.0.

Licensed under [Apache-2.0](https://github.com/fogline-dev/fogline/blob/main/LICENSE).
