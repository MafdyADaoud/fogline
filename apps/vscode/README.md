# Fogline for VS Code

Shows your local fog-of-war state in the editor gutter and offers a dismissible **2-minute brief?** prompt when you open an unfamiliar module (`score < θ`). Runs the exact `fogline-core` scoring engine locally via `fogline-wasm`, so it works completely offline with zero network calls.

## Privacy Guarantees

- Reads only `<workspace>/.fogline/ide-snapshot.json` (git-ignored, written with mode `0600` on Unix).
- Contains aggregate module metadata plus **only** your own `git config user.email` signals (empty when `user.email` is unset).
- Never includes teammate emails, names, signals, scores, or source code snippets.
- The parser strictly allow-lists fields and drops any unexpected properties.
- Webview briefs run with `enableScripts: false`, strict CSP (`default-src 'none'; style-src 'unsafe-inline'`), and full HTML escaping.

## Quickstart (Offline)

1. Generate the local IDE snapshot in your repository:

   ```bash
   fogline scan --ide-snapshot
   ```

2. Build the local `fogline-wasm` Node.js package (matches CI's `wasm-bindgen --target nodejs` step):

   ```bash
   cd apps/vscode
   npm install
   npm run build:wasm
   ```

3. Compile and run tests:

   ```bash
   npm test
   ```

4. Launch the Extension Development Host in VS Code from `apps/vscode/`.

## Commands

- **Fogline: Scan Workspace Locally** (`fogline.scanWorkspace`) — runs local `fogline scan <root> --ide-snapshot`.
- **Fogline: Show 2-Minute Module Brief** (`fogline.showBrief`) — opens the offline Webview brief for the active file's module.
- **Fogline: Clear Muted Module Prompts** (`fogline.clearMutedModules`) — re-enables brief prompts for previously muted modules.

## Settings

| Setting | Default | Description |
| --- | --- | --- |
| `fogline.snapshotPath` | `.fogline/ide-snapshot.json` | Workspace-relative path to the offline snapshot. |
| `fogline.cliPath` | `fogline` | Path to the local `fogline` CLI executable. |
| `fogline.promptOnUnfamiliar` | `true` | Offer a session-throttled brief prompt on modules where `score < θ`. |
| `fogline.wasmPackagePath` | `""` | Optional path override for `fogline_wasm.js`. |
