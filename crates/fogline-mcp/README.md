# fogline-mcp

Model Context Protocol server for [Fogline](https://github.com/fogline-dev/fogline), built on [`rmcp`](https://crates.io/crates/rmcp). It speaks MCP revisions up to `2026-07-28`; clients that use the `initialize` handshake get `2025-11-25` or the older revision they ask for. Exposes read tools (`who_understands`, `module_brief`, `coverage_risk`, `my_learning_path`, `search_knowledge`, `team_health` for leads/admins only), write tools (`teach_back` with interactive elicitation or inline answers, `record_decision`), resources, and grounded prompts over stdio (for local agents such as Claude Code) and Streamable HTTP with OAuth bearer JWT authentication (`mcp:read` / `mcp:write`) and RFC 9728 protected-resource metadata.

All individual data passes through `fogline-store`'s visibility checks (`visible_scores` and `search_visible_knowledge`), keeping scores and knowledge private by default.

This crate is a building block of the `fogline` command line ([`fogline`](https://crates.io/crates/fogline)). Its API is not stable before 1.0.

Licensed under [Apache-2.0](https://github.com/fogline-dev/fogline/blob/main/LICENSE).
