package dev.cookieinspector

import com.intellij.openapi.actionSystem.*
import com.intellij.openapi.application.ReadAction
import com.intellij.openapi.fileEditor.OpenFileDescriptor
import com.intellij.openapi.progress.*
import com.intellij.openapi.project.Project
import com.intellij.openapi.roots.ProjectFileIndex
import com.intellij.openapi.ui.DialogWrapper
import com.intellij.openapi.vfs.VirtualFile
import com.intellij.psi.PsiManager
import com.intellij.ui.components.*
import java.awt.BorderLayout
import java.awt.Dimension
import javax.swing.*

internal data class ResultRow(val file: VirtualFile, val path: String, val offset: Int,
                             val rules: Set<String>, val unknown: Boolean, val revision: Revision? = null, val states: Set<String> = emptySet()) {
    fun accepts(pathFilter: String, rule: String, onlyUnknown: Boolean) =
        revision?.current() != false && (!onlyUnknown || unknown) && path.contains(pathFilter, true) && rules.any { it.contains(rule, true) }
    override fun toString() = (if (unknown) "UNKNOWN  " else "") + path + "  " + rules.joinToString() + states.joinToString("") { " | " + message(it) }
}

class ProjectReview : AnAction() {
    override fun actionPerformed(e: AnActionEvent) {
        val project = e.project ?: return
        object : Task.Backgroundable(project, "Cookie Inspector", true) {
            val rows = mutableListOf<ResultRow>()
            override fun run(indicator: ProgressIndicator) {
                val index = ProjectFileIndex.getInstance(project)
                val files = mutableListOf<VirtualFile>()
                index.iterateContent { file ->
                    indicator.checkCanceled()
                    if (!file.isDirectory && !file.fileType.isBinary) files.add(file)
                    true
                }
                for (file in files) {
                    indicator.checkCanceled()
                    val work = ReadAction.nonBlocking<Work?> {
                        if (!file.isValid || !index.isInContent(file)) return@nonBlocking null
                        PsiManager.getInstance(project).findFile(file)?.let(::capture)
                    }.expireWith(project).executeSynchronously() ?: continue
                    val checked = work.evaluate()
                    indicator.checkCanceled()
                    if (!checked.revision.current()) continue
                    val path = file.path.removePrefix(project.basePath.orEmpty() + "/")
                    rows.addAll(checked.hits.map { ResultRow(file, path, it.range.startOffset, it.rules, it.unknown, checked.revision, it.states) })
                }
            }
            override fun onSuccess() {
                if (!project.isDisposed) ReviewDialog(project, rows).show()
            }
        }.queue()
    }
}

private class ReviewDialog(val owner: Project, val rows: List<ResultRow>) : DialogWrapper(owner) {
    private val list = JBList<ResultRow>()
    private val path = JBTextField(14)
    private val rule = JBTextField(14)
    private val unknown = JCheckBox("UNKNOWN")
    private fun filter() {
        list.setListData(rows.filter { it.accepts(path.text, rule.text, unknown.isSelected) }.toTypedArray())
        list.selectedIndex = if (list.model.size > 0) 0 else -1
        isOKActionEnabled = list.model.size > 0
        title = "Cookie Inspector  ${list.model.size} / ${rows.size}"
    }
    init {
        init()
        setOKButtonText("Open")
        list.addMouseListener(object : java.awt.event.MouseAdapter() {
            override fun mouseClicked(e: java.awt.event.MouseEvent) {
                if (e.clickCount == 2 && list.selectedValue != null) doOKAction()
            }
        })
        filter()
    }
    override fun createCenterPanel() = JPanel(BorderLayout()).apply {
        add(JPanel().apply {
            add(JLabel("File")); add(path); add(JLabel("Rule")); add(rule); add(unknown)
            add(JButton("Filter").apply { addActionListener { filter() } })
        }, BorderLayout.NORTH)
        add(JBScrollPane(list), BorderLayout.CENTER)
        add(JLabel("Static literals in project content only. Run again after edits."), BorderLayout.SOUTH)
        preferredSize = Dimension(760,420)
    }
    override fun doOKAction() {
        val row = list.selectedValue ?: return
        super.doOKAction()
        if (row.file.isValid && row.revision?.current() != false) OpenFileDescriptor(owner,row.file,row.offset).navigate(true)
    }
}
