package dev.fogline.jetbrains

import kotlin.math.exp
import kotlin.math.max
import kotlin.math.min
import kotlin.math.pow

/**
 * Pure Kotlin parity port of Fogline Formulas 1–6 (`crates/fogline-core/src/score.rs`).
 *
 * Zero hardcoded scoring constants: every threshold, half-life, saturation constant, and weight
 * comes strictly from [ScoringConfig] loaded from `.fogline/ide-snapshot.json`.
 */
data class CriticalityInputs(
    val churn: Double,
    val incidents: Double,
    val fanin: Double,
    val overrideBoost: Double,
)

data class CriticalityWeights(
    val churn: Double,
    val incidents: Double,
    val fanin: Double,
)

data class ScoringConfig(
    val halfLifeDays: Double,
    val tau: Double,
    val expertThreshold: Double,
    val minExperts: Int,
    val criticalThreshold: Double,
    val criticalPaths: List<String>,
    val weights: Map<String, Double>,
    val criticalityWeights: CriticalityWeights,
) {
    fun weightFor(kind: String): Double = weights[kind] ?: 0.0
}

data class Signal(
    val kind: String,
    val quality: Double,
    val ageDays: Double,
    val linesChangedSince: Long,
)

enum class FogLevel(val label: String) {
    CLEAR("Clear"),
    MISTY("Misty"),
    FOG("Fog"),
}

data class ModuleEvaluation(
    val module: IdeModuleSnapshot,
    val myScore: Double,
    val expertThreshold: Double,
    val fogLevel: FogLevel,
    val criticality: Double,
    val isCritical: Boolean,
    val experts: Int,
    val minExperts: Int,
    val coverageGap: Int,
    val comprehensionDebt: Double,
    val aiShare: Double,
)

object FoglineScoring {
    /** Forgetting: weight left after `ageDays` with the given half-life. */
    fun timeDecay(ageDays: Double, halfLifeDays: Double): Double {
        if (halfLifeDays <= 0.0) return 0.0
        return 2.0.pow(-max(ageDays, 0.0) / halfLifeDays)
    }

    /** Change decay: share of the module still unchanged since the signal. */
    fun changeDecay(linesChangedSince: Long, moduleSizeLines: Long): Double {
        if (moduleSizeLines <= 0L) return 0.0
        val ratio = linesChangedSince.toDouble() / moduleSizeLines.toDouble()
        return max(1.0 - ratio, 0.0)
    }

    /** Formula 1: weighted, decayed sum of one person's signals on one module. */
    fun evidence(signals: List<Signal>, moduleSizeLines: Long, config: ScoringConfig): Double =
        signals.sumOf { s ->
            config.weightFor(s.kind) *
                s.quality.coerceIn(0.0, 1.0) *
                timeDecay(s.ageDays, config.halfLifeDays) *
                changeDecay(s.linesChangedSince, moduleSizeLines)
        }

    /** Formula 2: saturating squash from raw evidence into `[0, 1]`. */
    fun score(rawEvidence: Double, tau: Double): Double {
        if (tau <= 0.0) return 0.0
        return 1.0 - exp(-max(rawEvidence, 0.0) / tau)
    }

    /** Formulas 1 + 2 combined for one member on one module. */
    fun memberScore(signals: List<Signal>, moduleSizeLines: Long, config: ScoringConfig): Double =
        score(evidence(signals, moduleSizeLines, config), config.tau)

    /** Formula 3: whether a score meets or exceeds `expertThreshold`. */
    fun isExpert(memberScore: Double, expertThreshold: Double): Boolean =
        memberScore >= expertThreshold

    /** Formula 3: count members whose score meets `expertThreshold`. */
    fun countExperts(memberScores: List<Double>, expertThreshold: Double): Int =
        memberScores.count { isExpert(it, expertThreshold) }

    /** Formula 4: normalized module criticality in `[0, 1]`. */
    fun criticality(inputs: CriticalityInputs, weights: CriticalityWeights): Double {
        val raw =
            weights.churn * max(inputs.churn, 0.0) +
                weights.incidents * max(inputs.incidents, 0.0) +
                weights.fanin * max(inputs.fanin, 0.0) +
                inputs.overrideBoost
        return raw.coerceIn(0.0, 1.0)
    }

    /** Formula 4 with policy override floor for listed critical paths. */
    fun effectiveCriticality(
        criticalityScore: Double,
        listedInConfig: Boolean,
        criticalThreshold: Double,
    ): Double = if (listedInConfig) max(criticalityScore, criticalThreshold) else criticalityScore

    /** Whether a module is critical under resolved policy. */
    fun isCritical(
        criticalityScore: Double,
        listedInConfig: Boolean,
        criticalThreshold: Double,
    ): Boolean = listedInConfig || criticalityScore >= criticalThreshold

    /** Formula 5: fraction of critical modules meeting `minExperts` (`null` when none). */
    fun understandingCoverage(expertsPerCriticalModule: List<Int>, minExperts: Int): Double? {
        if (expertsPerCriticalModule.isEmpty()) return null
        val covered = expertsPerCriticalModule.count { it >= minExperts }
        return covered.toDouble() / expertsPerCriticalModule.size.toDouble()
    }

    /** Formula 6: module comprehension debt used to rank fog and briefs. */
    fun comprehensionDebt(
        criticality: Double,
        experts: Int,
        minExperts: Int,
        aiShare: Double,
    ): Double {
        val missing = max(minExperts - experts, 0).toDouble()
        return criticality.coerceIn(0.0, 1.0) * missing * (1.0 + aiShare.coerceIn(0.0, 1.0))
    }

    /** Classify personal fog level from local score vs `expertThreshold` (θ). */
    fun fogLevel(score: Double, expertThreshold: Double): FogLevel =
        when {
            score >= expertThreshold -> FogLevel.CLEAR
            score > 0.0 -> FogLevel.MISTY
            else -> FogLevel.FOG
        }

    /** Evaluate one snapshot module using only local `mySignals` and aggregate stats. */
    fun evaluateModule(module: IdeModuleSnapshot, config: ScoringConfig): ModuleEvaluation {
        val localScore = memberScore(module.mySignals, module.lineCount, config)
        val rawCrit = criticality(module.criticalityInputs, config.criticalityWeights)
        val effCrit = effectiveCriticality(rawCrit, module.listedCritical, config.criticalThreshold)
        val critical = isCritical(effCrit, module.listedCritical, config.criticalThreshold)
        val threshold = module.expertThreshold
        val minExp = module.minExperts
        val ai = module.aiShare.coerceIn(0.0, 1.0)
        val debt = comprehensionDebt(effCrit, module.experts, minExp, ai)
        val gap = max(minExp - module.experts, 0)
        return ModuleEvaluation(
            module = module,
            myScore = min(1.0, max(0.0, localScore)),
            expertThreshold = threshold,
            fogLevel = fogLevel(localScore, threshold),
            criticality = effCrit,
            isCritical = critical,
            experts = module.experts,
            minExperts = minExp,
            coverageGap = gap,
            comprehensionDebt = debt,
            aiShare = ai,
        )
    }
}
