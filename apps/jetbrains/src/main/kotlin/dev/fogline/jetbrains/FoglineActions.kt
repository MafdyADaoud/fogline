package dev.fogline.jetbrains

import com.intellij.codeInsight.daemon.DaemonCodeAnalyzer
import com.intellij.execution.configurations.GeneralCommandLine
import com.intellij.execution.process.CapturingProcessHandler
import com.intellij.notification.NotificationGroupManager
import com.intellij.notification.NotificationType
import com.intellij.openapi.actionSystem.AnAction
import com.intellij.openapi.actionSystem.AnActionEvent
import com.intellij.openapi.actionSystem.CommonDataKeys
import com.intellij.openapi.progress.ProgressIndicator
import com.intellij.openapi.progress.Task
import com.intellij.openapi.ui.Messages
import java.nio.file.Path

/**
 * Runs `fogline scan <basePath> --ide-snapshot` in the background using [GeneralCommandLine]
 * with an explicit argv list (never a shell command string).
 */
class FoglineScanAction : AnAction() {
    override fun actionPerformed(e: AnActionEvent) {
        val project = e.project ?: return
        val basePath = project.basePath ?: return
        val cliPath = "fogline"

        object : Task.Backgroundable(project, "Fogline: Scanning workspace locally", false) {
            override fun run(indicator: ProgressIndicator) {
                val cmd = GeneralCommandLine(listOf(cliPath, "scan", basePath, "--ide-snapshot"))
                    .withWorkDirectory(basePath)
                val result = runCatching {
                    CapturingProcessHandler(cmd).runProcess(60_000)
                }
                val notify = NotificationGroupManager.getInstance().getNotificationGroup("Fogline")
                result.fold(
                    onSuccess = { output ->
                        if (output.exitCode == 0) {
                            DaemonCodeAnalyzer.getInstance(project).restart()
                            notify.createNotification(
                                "Fogline snapshot refreshed (.fogline/ide-snapshot.json).",
                                NotificationType.INFORMATION,
                            ).notify(project)
                        } else {
                            notify.createNotification(
                                "Fogline scan failed (exit ${output.exitCode}): ${output.stderr.take(300)}",
                                NotificationType.ERROR,
                            ).notify(project)
                        }
                    },
                    onFailure = { err ->
                        notify.createNotification(
                            "Could not run `fogline`: ${err.message}",
                            NotificationType.ERROR,
                        ).notify(project)
                    },
                )
            }
        }.queue()
    }
}

/**
 * Displays the offline, HTML-escaped 2-minute module brief for the active editor file.
 */
class FoglineShowBriefAction : AnAction() {
    override fun actionPerformed(e: AnActionEvent) {
        val project = e.project ?: return
        val basePath = project.basePath ?: return
        val virtualFile = e.getData(CommonDataKeys.VIRTUAL_FILE) ?: return

        val snapshotPath = Path.of(basePath, SnapshotLoader.DEFAULT_SNAPSHOT_RELATIVE_PATH)
        val snapshot = runCatching { SnapshotLoader.loadFile(snapshotPath) }.getOrNull()
        if (snapshot == null) {
            Messages.showInfoMessage(
                project,
                "No snapshot found at ${SnapshotLoader.DEFAULT_SNAPSHOT_RELATIVE_PATH}. Run Fogline: Scan Workspace Locally first.",
                "Fogline",
            )
            return
        }

        val relPath = FoglineGutterProvider.relativeToBase(basePath, virtualFile.path)
        val module = relPath?.let { SnapshotLoader.resolveModuleForFile(snapshot, it) }
        if (module == null) {
            Messages.showInfoMessage(
                project,
                "Current file does not belong to a module in the Fogline snapshot.",
                "Fogline",
            )
            return
        }

        val eval = FoglineScoring.evaluateModule(module, snapshot.scoringConfig)
        val html = FoglineBriefRenderer.renderBriefHtml(snapshot.repoName, eval)
        Messages.showInfoMessage(project, html, "Fogline 2-Minute Brief")
    }
}
