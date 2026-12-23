package dev.fogline.jetbrains

import java.util.Locale

/**
 * Session-throttled, mutable "2-minute brief?" prompt controller and strictly HTML-escaped brief
 * renderer for unfamiliar modules (`myScore < expertThreshold`).
 *
 * Pure Kotlin with zero Swing/IDE coupling so prompt gating and XSS escaping are directly tested
 * under JUnit 5.
 */
class UnfamiliarPromptController(initialMuted: Iterable<String> = emptyList()) {
    private val offeredThisSession = LinkedHashSet<String>()
    private val mutedModules = LinkedHashSet<String>().apply { addAll(initialMuted) }

    fun shouldPrompt(moduleRoot: String, myScore: Double, expertThreshold: Double): Boolean {
        if (myScore >= expertThreshold) return false
        if (moduleRoot in mutedModules) return false
        if (moduleRoot in offeredThisSession) return false
        return true
    }

    fun markOffered(moduleRoot: String) {
        offeredThisSession.add(moduleRoot)
    }

    fun markDismissed(moduleRoot: String) {
        offeredThisSession.add(moduleRoot)
    }

    fun muteModule(moduleRoot: String) {
        mutedModules.add(moduleRoot)
        offeredThisSession.add(moduleRoot)
    }

    fun clearMuted() {
        mutedModules.clear()
    }

    fun mutedModules(): List<String> = mutedModules.sorted()
}

object FoglineBriefRenderer {
    /** Strictly escape untrusted text before interpolating into Swing/Webview HTML. */
    fun escapeHtml(input: String): String {
        val sb = StringBuilder(input.length)
        for (ch in input) {
            when (ch) {
                '&' -> sb.append("&amp;")
                '<' -> sb.append("&lt;")
                '>' -> sb.append("&gt;")
                '"' -> sb.append("&quot;")
                '\'' -> sb.append("&#39;")
                else -> sb.append(ch)
            }
        }
        return sb.toString()
    }

    /** Render an offline, strictly HTML-escaped 2-minute brief for one module evaluation. */
    fun renderBriefHtml(repoName: String, eval: ModuleEvaluation): String {
        val status = eval.fogLevel.label
        val aiPct = "%.1f".format(Locale.ROOT, eval.aiShare * 100.0)
        val critLabel = if (eval.isCritical) "Critical" else "Standard"
        val coverageText =
            if (eval.coverageGap == 0) {
                "Covered"
            } else {
                val noun = if (eval.coverageGap == 1) "expert" else "experts"
                "${eval.coverageGap} $noun short"
            }
        val sortedFiles = eval.module.files.sorted()
        val filesHtml =
            if (sortedFiles.isEmpty()) {
                "<p>No files recorded in snapshot.</p>"
            } else {
                "<ul>" + sortedFiles.joinToString("") { "<li><code>${escapeHtml(it)}</code></li>" } + "</ul>"
            }

        return buildString {
            append("<html><body>")
            append("<h2>${escapeHtml(eval.module.rootPath)} (${escapeHtml(status)})</h2>")
            append(
                "<p>${escapeHtml(repoName)} · ${escapeHtml(eval.module.language)} · " +
                    "${eval.module.lineCount} lines · fan-in ${eval.module.fanIn} · " +
                    "offline brief (no teammate data)</p>",
            )
            append("<ul>")
            append(
                "<li><b>Your score vs &theta;:</b> ${"%.2f".format(Locale.ROOT, eval.myScore)} / " +
                    "${"%.2f".format(Locale.ROOT, eval.expertThreshold)} (${eval.module.mySignals.size} personal signals)</li>",
            )
            append(
                "<li><b>Criticality:</b> ${"%.2f".format(Locale.ROOT, eval.criticality)} (${escapeHtml(critLabel)})</li>",
            )
            append(
                "<li><b>AI share:</b> $aiPct% · comprehension debt ${"%.2f".format(Locale.ROOT, eval.comprehensionDebt)}</li>",
            )
            append(
                "<li><b>Experts:</b> ${eval.experts} / ${eval.minExperts} (${escapeHtml(coverageText)})</li>",
            )
            append("</ul>")
            append("<h3>Files (${sortedFiles.size})</h3>")
            append(filesHtml)
            append("<h3>Push back the fog</h3>")
            append("<p>Run a private self-check on your current changes: <code>fogline check</code></p>")
            append("</body></html>")
        }
    }
}
