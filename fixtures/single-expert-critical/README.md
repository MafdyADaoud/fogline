# `single-expert-critical` fixture

A 4-commit Rust repository with `.fogline.yml` configuring `min_experts: 2` and `critical_paths_add: ["src/payments/**", "src/auth/**"]`:

- `src/payments` is critical (via config, churn across 3 commits, and fan-in from `src/app`), but only Alice has touched it (1 expert < 2 -> uncovered, high comprehension debt).
- `src/auth` is critical and has substantive contributions from both Alice and Bob (2 experts >= 2 -> covered).
- `src/app` and `src/util` are non-critical modules.
- Expected Understanding Coverage: `1 / 2 = 0.5`.

See `expected.json` for exact expected module metadata.
