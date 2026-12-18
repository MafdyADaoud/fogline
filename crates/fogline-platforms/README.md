# fogline-platforms

Code platform adapters for [Fogline](https://github.com/MafdyADaoud/fogline) behind the unified `CodePlatform` trait. Supports GitHub App mode and GitHub Action mode (reading diffs and files strictly from the local runner with an egress guard so no source code leaves the runner).

This crate is a building block of the `fogline` command line ([`fogline`](https://crates.io/crates/fogline)). Its API is not stable before 1.0.

Licensed under [Apache-2.0](https://github.com/MafdyADaoud/fogline/blob/main/LICENSE).
