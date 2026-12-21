// Compiles `fogline-wasm` for `wasm32-unknown-unknown` and generates the Node.js package
// consumed offline by the VS Code extension, matching `.github/workflows/ci.yml`.

import { spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const extRoot = path.resolve(here, "..");
const repoRoot = path.resolve(extRoot, "../..");
const outDir = path.join(extRoot, "wasm-pkg");
const wasmArtifact = path.join(
  repoRoot,
  "target",
  "wasm32-unknown-unknown",
  "release",
  "fogline_wasm.wasm",
);

function run(cmd, args, cwd) {
  const res = spawnSync(cmd, args, { cwd, stdio: "inherit" });
  if (res.error) {
    if (res.error.code === "ENOENT") {
      throw new Error(`Required tool \`${cmd}\` was not found on PATH.`);
    }
    throw res.error;
  }
  if (res.status !== 0) {
    throw new Error(`\`${cmd} ${args.join(" ")}\` exited with status ${res.status}.`);
  }
}

function readExpectedWasmBindgenVersion() {
  const res = spawnSync("cargo", ["metadata", "--locked", "--format-version", "1"], {
    cwd: repoRoot,
    encoding: "utf8",
    maxBuffer: 32 * 1024 * 1024,
  });
  if (res.error || res.status !== 0) {
    return null;
  }
  const meta = JSON.parse(res.stdout);
  const pkg = meta.packages.find((p) => p.name === "wasm-bindgen");
  return pkg ? pkg.version : null;
}

const bindgenVersion = readExpectedWasmBindgenVersion();
const probe = spawnSync("wasm-bindgen", ["--version"], { encoding: "utf8" });
if (probe.error || probe.status !== 0) {
  const hint = bindgenVersion ? ` --version ${bindgenVersion}` : "";
  console.error(
    [
      "error: `wasm-bindgen` CLI is required to package fogline-wasm for VS Code.",
      `Install the version matching Cargo.lock with: cargo install wasm-bindgen-cli${hint}`,
      "Or download the matching release from https://github.com/rustwasm/wasm-bindgen/releases.",
    ].join("\n"),
  );
  process.exit(1);
}

console.log("Building fogline-wasm (wasm32-unknown-unknown, release)...");
run(
  "cargo",
  ["build", "--locked", "--release", "-p", "fogline-wasm", "--target", "wasm32-unknown-unknown"],
  repoRoot,
);

fs.mkdirSync(outDir, { recursive: true });
console.log(`Generating Node.js WASM package in ${outDir}...`);
run(
  "wasm-bindgen",
  ["--target", "nodejs", "--out-dir", outDir, wasmArtifact],
  repoRoot,
);

console.log("Built fogline-wasm package at", path.join(outDir, "fogline_wasm.js"));
