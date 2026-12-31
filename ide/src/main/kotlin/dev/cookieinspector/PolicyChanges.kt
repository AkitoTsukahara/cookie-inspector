package dev.cookieinspector

import com.intellij.codeInsight.daemon.DaemonCodeAnalyzer
import com.intellij.openapi.application.ApplicationManager
import com.intellij.openapi.editor.event.DocumentEvent
import com.intellij.openapi.editor.event.DocumentListener
import com.intellij.openapi.fileEditor.FileDocumentManager
import com.intellij.openapi.project.ProjectManager
import com.intellij.openapi.vfs.newvfs.BulkFileListener
import com.intellij.openapi.vfs.newvfs.events.*
import java.util.concurrent.atomic.AtomicBoolean

internal val policyGeneration = java.util.concurrent.atomic.AtomicLong()

class PolicyChanges : BulkFileListener, DocumentListener {
    private val queued = AtomicBoolean()
    private fun refresh() {
        policyGeneration.incrementAndGet()
        if (!queued.compareAndSet(false, true)) return
        ApplicationManager.getApplication().invokeLater {
            queued.set(false)
            for (project in ProjectManager.getInstance().openProjects) {
                if (project.isDisposed) continue
                val manager = com.intellij.psi.PsiManager.getInstance(project)
                val daemon = DaemonCodeAnalyzer.getInstance(project)
                for (file in com.intellij.openapi.fileEditor.FileEditorManager.getInstance(project).openFiles) {
                    if (file.isValid) manager.findFile(file)?.let { daemon.restart(it, "Cookie Inspector policy changed") }
                }
            }
        }
    }
    override fun documentChanged(event: DocumentEvent) {
        if (FileDocumentManager.getInstance().getFile(event.document)?.name == POLICY) refresh()
    }
    override fun after(events: List<VFileEvent>) {
        if (events.any { it.path.substringAfterLast('/') == POLICY ||
                it is VFilePropertyChangeEvent && it.oldValue == POLICY }) refresh()
    }
}
