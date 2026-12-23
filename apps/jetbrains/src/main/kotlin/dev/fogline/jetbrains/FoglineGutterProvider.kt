package dev.fogline.jetbrains

import com.intellij.codeInsight.daemon.LineMarkerInfo
import com.intellij.codeInsight.daemon.LineMarkerProvider
import com.intellij.openapi.editor.markup.GutterIconRenderer
import com.intellij.openapi.util.IconLoader
import com.intellij.psi.PsiElement
import java.nio.file.Path
import java.util.Locale
import javax.swing.Icon

/**
 * Renders clear / misty / dense-fog gutter markers on the first leaf element of each file that
 * maps to a module in `.fogline/ide-snapshot.json`.
 *
 * Tooltips contain strictly the local user's score vs `θ` plus aggregate module metrics — never
 * teammate names, emails, or scores.
 */
class FoglineGutterProvider : LineMarkerProvider {
    override fun getLineMarkerInfo(element: PsiElement): LineMarkerInfo<*>? {
        if (element.firstChild != null || element.textOffset != 0) return null
        val file = element.containingFile?.virtualFile ?: return null
        val project = element.project
        val basePath = project.basePath ?: return null

        val snapshotPath = Path.of(basePath, SnapshotLoader.DEFAULT_SNAPSHOT_RELATIVE_PATH)
        val snapshot = runCatching { SnapshotLoader.loadFile(snapshotPath) }.getOrNull() ?: return null
        val relPath = relativeToBase(basePath, file.path) ?: return null
        val module = SnapshotLoader.resolveModuleForFile(snapshot, relPath) ?: return null
        val evaluation = FoglineScoring.evaluateModule(module, snapshot.scoringConfig)
        val icon = iconFor(evaluation.fogLevel)
        val tooltip = formatTooltip(evaluation)

        return LineMarkerInfo(
            element,
            element.textRange,
            icon,
            { tooltip },
            null,
            GutterIconRenderer.Alignment.LEFT,
            { "Fogline: ${evaluation.fogLevel.label}" },
        )
    }

    companion object {
        private val CLEAR_ICON: Icon by lazy {
            IconLoader.getIcon("/icons/fog-clear.svg", FoglineGutterProvider::class.java)
        }
        private val MISTY_ICON: Icon by lazy {
            IconLoader.getIcon("/icons/fog-misty.svg", FoglineGutterProvider::class.java)
        }
        private val FOG_ICON: Icon by lazy {
            IconLoader.getIcon("/icons/fog-dense.svg", FoglineGutterProvider::class.java)
        }

        fun iconFor(level: FogLevel): Icon =
            when (level) {
                FogLevel.CLEAR -> CLEAR_ICON
                FogLevel.MISTY -> MISTY_ICON
                FogLevel.FOG -> FOG_ICON
            }

        fun formatTooltip(eval: ModuleEvaluation): String {
            val critTag = if (eval.isCritical) " (critical)" else ""
            val aiPct = "%.1f".format(Locale.ROOT, eval.aiShare * 100.0)
            return buildString {
                append("Fogline · ${eval.fogLevel.label} — ${eval.module.rootPath}\n")
                append("Your score: ${"%.2f".format(Locale.ROOT, eval.myScore)} / θ ${"%.2f".format(Locale.ROOT, eval.expertThreshold)}\n")
                append("Criticality: ${"%.2f".format(Locale.ROOT, eval.criticality)}$critTag\n")
                append("AI share: $aiPct%\n")
                append("Experts: ${eval.experts} / ${eval.minExperts}\n")
                append("Offline local evaluation. No teammate scores or names are included.")
            }
        }

        internal fun relativeToBase(basePath: String, filePath: String): String? {
            val base = Path.of(basePath).normalize()
            val file = Path.of(filePath).normalize()
            if (!file.startsWith(base) || file == base) return null
            return SnapshotLoader.normalizeRelPath(base.relativize(file).toString())
        }
    }
}
