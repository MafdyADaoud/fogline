# fogline-git

Reads git history for [Fogline](https://github.com/fogline-dev/fogline): per-commit line counts and who or what wrote each line, from [Git AI](https://github.com/acunniffe/git-ai) notes under `refs/notes/ai` and AI `Co-authored-by` trailers. Lines with no attribution data stay `unknown`; nothing is guessed.

This crate is a building block of the `fogline` command line ([`fogline`](https://crates.io/crates/fogline)). Its API is not stable before 1.0.

Licensed under [Apache-2.0](https://github.com/fogline-dev/fogline/blob/main/LICENSE).
