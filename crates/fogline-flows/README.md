# fogline-flows

The pull request flows of [Fogline](https://github.com/fogline-dev/fogline): comprehension briefings, merge gates and private self-checks. The `fogline` command line calls them, and a server can call the same code.

The functions take a code platform, an LLM service and a store, and return typed errors. They read no environment variables and print nothing. The caller passes in the current time.

This crate is a building block of the `fogline` command line ([`fogline`](https://crates.io/crates/fogline)). Its API is not stable before 1.0.

Licensed under [Apache-2.0](https://github.com/fogline-dev/fogline/blob/main/LICENSE).
