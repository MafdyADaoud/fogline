package dev.fogline.jetbrains

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import kotlin.math.abs

class FoglineScoringTest {
    private val eps = 1e-9

    private fun balancedConfig(): ScoringConfig =
        ScoringConfig(
            halfLifeDays = 90.0,
            tau = 2.0,
            expertThreshold = 0.6,
            minExperts = 2,
            criticalThreshold = 0.5,
            criticalPaths = listOf("src/pay/**"),
            weights = mapOf(
                "incident_fix" to 1.0,
                "authored_human" to 1.0,
                "explain_back" to 0.9,
                "review_substantive" to 0.7,
                "edited_ai_code" to 0.6,
                "answered_question" to 0.6,
                "authored_unknown" to 0.5,
                "teach_back" to 0.5,
                "recorded_decision" to 0.4,
                "authored_ai_accepted" to 0.15,
                "brief_read" to 0.1,
                "approve_only" to 0.05,
            ),
            criticalityWeights = CriticalityWeights(churn = 0.4, incidents = 0.4, fanin = 0.2),
        )

    @Test
    fun timeAndChangeDecayMatchFoglineCore() {
        assertTrue(abs(FoglineScoring.timeDecay(0.0, 90.0) - 1.0) < eps)
        assertTrue(abs(FoglineScoring.timeDecay(90.0, 90.0) - 0.5) < eps)
        assertTrue(abs(FoglineScoring.timeDecay(180.0, 90.0) - 0.25) < eps)
        assertEquals(0.0, FoglineScoring.timeDecay(10.0, 0.0))

        assertTrue(abs(FoglineScoring.changeDecay(0, 400) - 1.0) < eps)
        assertTrue(abs(FoglineScoring.changeDecay(100, 400) - 0.75) < eps)
        assertEquals(0.0, FoglineScoring.changeDecay(500, 400))
        assertEquals(0.0, FoglineScoring.changeDecay(10, 0))
    }

    @Test
    fun evidenceSaturationCriticalityCoverageAndDebtMatchFormulas1To6() {
        val cfg = balancedConfig()

        // Rubber-stamping 10 AI PRs never reaches expert_threshold.
        val approveSignals = List(10) { Signal("approve_only", quality = 1.0, ageDays = 0.0, linesChangedSince = 0L) }
        val approveScore = FoglineScoring.memberScore(approveSignals, 1000L, cfg)
        assertTrue(approveScore < cfg.expertThreshold)
        assertEquals(FogLevel.MISTY, FoglineScoring.fogLevel(approveScore, cfg.expertThreshold))
        assertEquals(FogLevel.FOG, FoglineScoring.fogLevel(0.0, cfg.expertThreshold))
        assertEquals(FogLevel.CLEAR, FoglineScoring.fogLevel(cfg.expertThreshold, cfg.expertThreshold))

        // Unknown authorship sits halfway between 0 and authored_human.
        val humanEv = FoglineScoring.evidence(listOf(Signal("authored_human", 1.0, 0.0, 0L)), 1000L, cfg)
        val unknownEv = FoglineScoring.evidence(listOf(Signal("authored_unknown", 1.0, 0.0, 0L)), 1000L, cfg)
        val aiEv = FoglineScoring.evidence(listOf(Signal("authored_ai_accepted", 1.0, 0.0, 0L)), 1000L, cfg)
        assertTrue(abs(unknownEv - 0.5 * humanEv) < eps)
        assertTrue(aiEv < unknownEv && unknownEv < humanEv)

        // Criticality + policy floor + isCritical.
        val rawCrit = FoglineScoring.criticality(CriticalityInputs(0.1, 0.0, 0.0, 0.0), cfg.criticalityWeights)
        assertTrue(abs(rawCrit - 0.04) < eps)
        assertTrue(abs(FoglineScoring.effectiveCriticality(rawCrit, true, 0.5) - 0.5) < eps)
        assertTrue(abs(FoglineScoring.effectiveCriticality(0.8, true, 0.5) - 0.8) < eps)
        assertTrue(FoglineScoring.isCritical(rawCrit, true, 0.5))
        assertFalse(FoglineScoring.isCritical(rawCrit, false, 0.5))

        // Understanding coverage (Formula 5).
        assertEquals(0.5, FoglineScoring.understandingCoverage(listOf(0, 1, 2, 3), 2))
        assertNull(FoglineScoring.understandingCoverage(emptyList(), 2))

        // Comprehension debt (Formula 6).
        assertEquals(0.0, FoglineScoring.comprehensionDebt(1.0, 2, 2, 0.9))
        assertTrue(abs(FoglineScoring.comprehensionDebt(0.8, 1, 2, 0.4) - 1.12) < eps)
    }

    @Test
    fun snapshotLoaderDropsTeammateDataAndRespectsSegmentBoundaries() {
        val raw = """
            {
              "schema_version": 1,
              "generated_at": 1765000000,
              "repo_name": "demo-repo",
              "teammate_emails": ["bob.secret@example.com"],
              "scoring_config": {
                "half_life_days": 90,
                "tau": 2.0,
                "expert_threshold": 0.6,
                "min_experts": 2,
                "critical_threshold": 0.5,
                "critical_paths": ["src/pay/**"],
                "weights": { "explain_back": 0.9 },
                "criticality_weights": { "churn": 0.4, "incidents": 0.4, "fanin": 0.2 }
              },
              "modules": [
                {
                  "root_path": "src/pay",
                  "language": "rust",
                  "files": ["src/pay/mod.rs"],
                  "line_count": 200,
                  "ai_share": 0.4,
                  "fan_in": 3,
                  "criticality_inputs": { "churn": 0.9, "incidents": 0.0, "fanin": 1.0, "override_boost": 0.0 },
                  "listed_critical": true,
                  "experts": 1,
                  "min_experts": 2,
                  "expert_threshold": 0.6,
                  "best_score": 0.95,
                  "member_scores": { "bob.secret@example.com": 0.95 },
                  "my_signals": [
                    { "kind": "explain_back", "quality": 1.0, "age_days": 5, "lines_changed_since": 0 }
                  ]
                },
                {
                  "root_path": "src/payments",
                  "language": "rust",
                  "files": ["src/payments/index.rs"],
                  "line_count": 80,
                  "ai_share": 0.1,
                  "fan_in": 0,
                  "criticality_inputs": { "churn": 0.1, "incidents": 0.0, "fanin": 0.0, "override_boost": 0.0 },
                  "listed_critical": false,
                  "experts": 0,
                  "min_experts": 2,
                  "expert_threshold": 0.6,
                  "my_signals": []
                }
              ]
            }
        """.trimIndent()

        val snap = SnapshotLoader.parse(raw)
        assertEquals(1, snap.schemaVersion)
        assertEquals(2, snap.modules.size)
        assertEquals("src/pay", SnapshotLoader.resolveModuleForFile(snap, ".\\src\\pay\\new.rs")?.rootPath)
        assertEquals("src/payments", SnapshotLoader.resolveModuleForFile(snap, "src/payments/other.rs")?.rootPath)
        assertNull(SnapshotLoader.resolveModuleForFile(snap, "../escape.rs"))

        val eval = FoglineScoring.evaluateModule(snap.modules[0], snap.scoringConfig)
        val tooltip = FoglineGutterProvider.formatTooltip(eval)
        assertFalse(tooltip.contains("bob.secret"))
        assertFalse(tooltip.contains("0.95"))
        assertTrue(tooltip.contains("No teammate scores or names"))

        // Unsupported schema version is rejected.
        assertThrows(IllegalArgumentException::class.java) {
            SnapshotLoader.parse("""{"schema_version": 99}""")
        }
    }

    @Test
    fun briefPromptThrottlesPerSessionMutesAndEscapesHtml() {
        val ctrl = UnfamiliarPromptController()
        assertFalse(ctrl.shouldPrompt("src/clear", 0.6, 0.6))
        assertTrue(ctrl.shouldPrompt("src/pay", 0.2, 0.6))
        ctrl.markOffered("src/pay")
        assertFalse(ctrl.shouldPrompt("src/pay", 0.2, 0.6))

        ctrl.muteModule("src/legacy")
        val next = UnfamiliarPromptController(ctrl.mutedModules())
        assertFalse(next.shouldPrompt("src/legacy", 0.0, 0.6))
        next.clearMuted()
        assertTrue(next.shouldPrompt("src/legacy", 0.0, 0.6))

        val escaped = FoglineBriefRenderer.escapeHtml("""<script>"a"&'b'</script>""")
        assertEquals("&lt;script&gt;&quot;a&quot;&amp;&#39;b&#39;&lt;/script&gt;", escaped)

        val mod = IdeModuleSnapshot(
            rootPath = "src/<script>alert(1)</script>",
            language = "rust",
            files = listOf("src/<img src=x onerror=alert(2)>.rs"),
            lineCount = 100L,
            aiShare = 0.5,
            fanIn = 2,
            criticalityInputs = CriticalityInputs(0.8, 0.8, 0.5, 0.0),
            listedCritical = true,
            experts = 1,
            minExperts = 2,
            expertThreshold = 0.6,
            mySignals = emptyList(),
        )
        val eval = FoglineScoring.evaluateModule(mod, balancedConfig())
        val html = FoglineBriefRenderer.renderBriefHtml("<svg onload=alert(3)>", eval)
        assertFalse(html.contains("<script>alert(1)</script>"))
        assertFalse(html.contains("<img src=x onerror=alert(2)>"))
        assertFalse(html.contains("<svg onload=alert(3)>"))
        assertTrue(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"))
        assertTrue(html.contains("no teammate data"))
    }
}
