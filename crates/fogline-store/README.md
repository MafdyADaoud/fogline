# fogline-store

Local SQLite storage for [Fogline](https://github.com/MafdyADaoud/fogline) scans. Writes are idempotent, each scan is written in one transaction, and individual scores are only read back through privacy-checked queries.

This crate is a building block of the `fogline` command line ([`fogline-cli`](https://crates.io/crates/fogline-cli)). Its API is not stable before 1.0.

Licensed under [Apache-2.0](https://github.com/MafdyADaoud/fogline/blob/main/LICENSE).
