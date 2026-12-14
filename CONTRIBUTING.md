# Contributing to Fogline

Thanks for being here this early. Fogline is pre-alpha, so your ideas and code can shape it more than at any later point.

## Ways to help

- ⭐ **Star the repo** and share it with a tech lead who worries about AI-written code.
- 💬 **Join a [discussion](https://github.com/MafdyADaoud/fogline/discussions)** about the scoring model, privacy or gamification.
- 🐛 **Report a bug** or 💡 **suggest a feature** with the [issue forms](https://github.com/MafdyADaoud/fogline/issues/new/choose).
- 🌐 **Add a language** to `fogline-parse` (tree-sitter grammars).
- 🧪 **Add a fixture repo** with known answers to `fixtures/`.
- 🤝 **Become a [design partner](https://github.com/MafdyADaoud/fogline/issues/new?template=design_partner.yml)** if you run an engineering team.

Look for issues labelled [`good first issue`](https://github.com/MafdyADaoud/fogline/labels/good%20first%20issue) and [`help wanted`](https://github.com/MafdyADaoud/fogline/labels/help%20wanted).

## Development setup

You need a stable Rust toolchain ([rustup](https://rustup.rs)). Optionally install [`just`](https://github.com/casey/just) for shortcuts, or open the repo in the included dev container / GitHub Codespaces.

```bash
git clone https://github.com/MafdyADaoud/fogline
cd fogline
cargo test --workspace
cargo run -p fogline-cli -- demo
```

## Before you open a pull request

```bash
cargo fmt --all
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

or simply `just check`.

- Keep PRs small and focused. One roadmap task per PR when there is one (for example `P1-03`).
- Add tests for every behaviour change. `fogline-core` changes need tests that show the scoring properties still hold.
- Use [Conventional Commits](https://www.conventionalcommits.org) for commit messages and PR titles.
- Update [CHANGELOG.md](CHANGELOG.md) under **Unreleased** for user-visible changes.
- Anything that changes **privacy, visibility or data storage** needs a maintainer's explicit approval.

## Using AI coding agents

AI-assisted contributions are welcome. Agents should follow [AGENTS.md](AGENTS.md). You remain the author: you must understand and be able to explain every line you submit. Reviewers may ask you to walk through it, which is the whole point of this project.

## Developer Certificate of Origin

By contributing, you agree that your contribution is licensed under the [Apache-2.0 license](LICENSE) and you certify the [Developer Certificate of Origin](https://developercertificate.org). Sign off your commits with `git commit -s`.

## Code of conduct

This project follows our [Code of Conduct](CODE_OF_CONDUCT.md). Be kind, be specific, assume good intent.
