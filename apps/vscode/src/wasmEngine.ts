import * as fs from "node:fs";
import * as path from "node:path";
import { classifyFogLevel } from "./gutter";
import type {
  IdeModuleSnapshot,
  ModuleEvaluation,
  ModuleScoreReport,
  RepoScoreReport,
  ScoringConfig,
  Signal,
  WasmModuleApi,
} from "./types";

function clamp01(n: number): number {
  return Math.min(1, Math.max(0, n));
}

function asWasmApi(mod: unknown): WasmModuleApi {
  const candidate =
    mod && typeof mod === "object" && "default" in mod && typeof (mod as { evaluateRepo?: unknown }).evaluateRepo !== "function"
      ? (mod as { default: unknown }).default
      : mod;
  if (!candidate || typeof candidate !== "object") {
    throw new Error("Loaded fogline-wasm module did not export an object.");
  }
  const api = candidate as Partial<WasmModuleApi>;
  if (
    typeof api.evaluateRepo !== "function" ||
    typeof api.evaluateModule !== "function" ||
    typeof api.memberScore !== "function" ||
    typeof api.balancedScoringConfig !== "function"
  ) {
    throw new Error(
      "Loaded fogline-wasm module is missing expected exports (evaluateRepo, evaluateModule, memberScore, balancedScoringConfig).",
    );
  }
  return api as WasmModuleApi;
}

/** Resolve the default path to the compiled Node.js `fogline-wasm` package inside the extension. */
export function defaultWasmPackagePath(extensionRoot: string): string {
  return path.join(extensionRoot, "wasm-pkg", "fogline_wasm.js");
}

/**
 * Local, offline wrapper over the compiled `fogline-wasm` Node.js package.
 * Never makes network calls and never touches teammate scores or signals.
 */
export class FoglineWasmEngine {
  constructor(private readonly api: WasmModuleApi) {}

  /** Load a compiled `fogline-wasm` package built with `wasm-bindgen --target nodejs`. */
  static loadFromPath(pkgJsPath: string): FoglineWasmEngine {
    const resolved = path.resolve(pkgJsPath);
    if (!fs.existsSync(resolved)) {
      throw new Error(
        `fogline-wasm package not found at \`${resolved}\`. Build it offline with \`npm run build:wasm\` in apps/vscode.`,
      );
    }
    // `wasm-bindgen --target nodejs` emits CommonJS, which loads synchronously and offline.
    // eslint-disable-next-line @typescript-eslint/no-require-imports
    const loaded: unknown = require(resolved);
    return new FoglineWasmEngine(asWasmApi(loaded));
  }

  /** Return the Balanced preset `ScoringConfig` from `fogline-wasm`. */
  balancedScoringConfig(): ScoringConfig {
    return JSON.parse(this.api.balancedScoringConfig()) as ScoringConfig;
  }

  /** Compute the local user's understanding score (`0..=1`) via WASM. */
  memberScore(signals: Signal[], moduleSizeLines: number, config: ScoringConfig): number {
    const sizeBigInt = BigInt(Math.max(0, Math.floor(moduleSizeLines)));
    return this.api.memberScore(
      JSON.stringify(signals),
      sizeBigInt,
      JSON.stringify(config),
    );
  }

  /** Evaluate one module's criticality and critical flag via WASM. */
  evaluateModuleRaw(mod: IdeModuleSnapshot, config: ScoringConfig): ModuleScoreReport {
    const input = {
      root_path: mod.root_path,
      line_count: mod.line_count,
      ai_share: mod.ai_share,
      criticality_inputs: mod.criticality_inputs,
      listed_critical: mod.listed_critical,
      // Aggregate metadata only: never pass teammate signals into WASM from the IDE snapshot.
      member_signals: [],
    };
    return JSON.parse(
      this.api.evaluateModule(JSON.stringify(input), JSON.stringify(config)),
    ) as ModuleScoreReport;
  }

  /** Evaluate a batch of raw `ModuleInput` objects via WASM (`evaluateRepo`). */
  evaluateRepo(inputs: unknown[], config: ScoringConfig): RepoScoreReport {
    return JSON.parse(
      this.api.evaluateRepo(JSON.stringify(inputs), JSON.stringify(config)),
    ) as RepoScoreReport;
  }

  /**
   * Evaluate one module for the local user completely offline:
   * - `myScore` comes from `wasm.memberScore(mod.my_signals, ...)`.
   * - `criticality` and `isCritical` come from `wasm.evaluateModule(...)`.
   * - `experts` uses the snapshot's aggregate count, and `comprehensionDebt` applies Formula 6
   *   with that aggregate count so we never fabricate teammate signals or leak scores.
   */
  evaluateModule(mod: IdeModuleSnapshot, config: ScoringConfig): ModuleEvaluation {
    const myScore = this.memberScore(mod.my_signals, mod.line_count, config);
    const raw = this.evaluateModuleRaw(mod, config);
    const expertThreshold = mod.expert_threshold ?? config.expert_threshold;
    const minExperts = mod.min_experts ?? config.min_experts;
    const coverageGap = Math.max(0, minExperts - mod.experts);
    const comprehensionDebt =
      clamp01(raw.criticality) * coverageGap * (1 + clamp01(mod.ai_share));

    return {
      module: mod,
      myScore,
      expertThreshold,
      fogLevel: classifyFogLevel(myScore, expertThreshold),
      criticality: raw.criticality,
      isCritical: raw.is_critical,
      experts: mod.experts,
      minExperts,
      coverageGap,
      comprehensionDebt,
      aiShare: mod.ai_share,
    };
  }
}
