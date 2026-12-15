# Run `just` to see all recipes.
default:
    @just --list

# Format, lint and test: what CI runs
check:
    cargo fmt --all --check
    cargo clippy --workspace --all-targets -- -D warnings
    cargo test --workspace

# Format the code
fmt:
    cargo fmt --all

# Run the scoring demo
demo:
    cargo run -p fogline -- demo

# Check that the core still compiles to WebAssembly
wasm:
    rustup target add wasm32-unknown-unknown
    cargo build -p fogline-core --target wasm32-unknown-unknown

# Licences, bans and advisories
deny:
    cargo deny check

# Record the README demo GIF with VHS (needs `vhs` and a release build of fogline on PATH)
gif:
    vhs docs/assets/quickstart.tape
