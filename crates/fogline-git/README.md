# fogline-git

Reads git history for [Fogline](https://github.com/MafdyADaoud/fogline): per-commit line counts and who or what wrote each line, from [Git AI](https://github.com/acunniffe/git-ai) notes under `refs/notes/ai` and AI `Co-authored-by` trailers. Lines with no attribution data stay `unknown`; nothing is guessed.

This crate is a building block of the `fogline` command line ([`fogline-cli`](https://crates.io/crates/fogline-cli)). Its API is not stable before 1.0.

Licensed under [Apache-2.0](https://github.com/MafdyADaoud/fogline/blob/main/LICENSE).
