package dev.cookieinspector

import com.google.gson.JsonObject
import com.google.gson.JsonParser
import com.intellij.openapi.actionSystem.*
import com.intellij.openapi.ui.DialogWrapper
import com.intellij.ui.components.JBScrollPane
import com.intellij.ui.components.JBTextArea
import java.awt.Dimension
import com.intellij.openapi.progress.*

internal object Report {
    private fun JsonObject.field(key: String) = get(key)?.takeIf { it.isJsonPrimitive }?.asString
        ?.take(180)?.replace(Regex("[\\p{Cntrl}]"), " ") ?: "—"

    fun render(input: String): String {
        require(input.length <= 2_097_152 && input.toByteArray().size <= 2_097_152)
        val root = JsonParser.parseString(input).asJsonObject
        require(root["schema_version"]?.toString() == "1")
        return buildString {
            when {
                root.has("findings") -> {
                    appendLine("Evidence: " + root.field("evidence"))
                    if (root.field("complete") == "false") appendLine("UNKNOWN | " + message("partial"))
                    for (item in root.getAsJsonArray("findings")) with(item.asJsonObject) {
                        val index = field("field_index").toIntOrNull()?.takeIf { it > 0 }
                        val line = field("line").toIntOrNull()?.takeIf { it > 0 }
                        val target = (index?.let { "#$it" } ?: "Field unknown") + (line?.let { " (L$it)" } ?: "")
                        val name = field("name").takeIf { it.none { c -> c in "=;:" } } ?: "—"
                        val source = when (field("source")) {
                            "policy" -> "policy (Report-only)"
                            "general" -> "general"
                            else -> "source unknown"
                        }
                        val status = when {
                            field("suppressed") == "true" -> "suppressed"
                            field("exception_status") == "expired" -> "inactive exception (expired)"
                            field("exception_status") == "time_unknown" -> "inactive exception (time unknown)"
                            field("inactive_exception") == "true" -> "inactive exception"
                            field("suppressed") == "false" -> "not suppressed"
                            else -> "suppression unknown"
                        }
                        appendLine("$target $name | $source | ${field("severity")} | $status")
                        val claim = if (root.field("evidence") == "static" && field("claim") == "observed") "static" else field("claim")
                        appendLine(listOf(field("rule"), field("verdict"), claim, field("reason"), field("basis"), field("needs"), field("fix")).joinToString(" | "))
                        appendLine()
                    }
                }
                root.has("changes") -> {
                    appendLine("Comparison")
                    for (blocker in root.getAsJsonArray("blockers")) appendLine("UNKNOWN | " + blocker.asString.take(80))
                    for (item in root.getAsJsonArray("changes")) with(item.asJsonObject) {
                        val group = getAsJsonObject("group")
                        appendLine(listOf(group.field("evidence"), group.field("name"), field("change"), field("subject"), field("reason")).joinToString(" | "))
                    }
                }
                root.has("entries") -> {
                    appendLine("Inventory")
                    for (item in root.getAsJsonArray("entries")) with(item.asJsonObject) {
                        val group = getAsJsonObject("group")
                        appendLine(listOf(group.field("evidence"), group.field("name"), group.field("purpose"), field("count")).joinToString(" | "))
                    }
                    for (item in root.getAsJsonArray("unresolved")) appendLine("UNKNOWN | " + item.asJsonObject.field("reason"))
                }
                else -> error("Unsupported report")
            }
        }
    }
}

class ViewReport : AnAction() {
    override fun actionPerformed(e: AnActionEvent) {
        val document = e.getData(CommonDataKeys.EDITOR)?.document
        val project = e.project ?: return
        val input = document?.takeIf { it.textLength <= 2_097_152 }?.immutableCharSequence
        object : Task.Backgroundable(project, "Cookie Inspector", true) {
            var summary = ""
            override fun run(indicator: ProgressIndicator) {
                summary = try {
                    Report.render(requireNotNull(input).toString())
                } catch (e: ProcessCanceledException) { throw e }
                  catch (e: java.util.concurrent.CancellationException) { throw e }
                  catch (_: RuntimeException) { "UNKNOWN | " + message("report") }
                indicator.checkCanceled()
            }
            override fun onSuccess() {
                if (!project.isDisposed) display(project, summary)
            }
        }.queue()
    }

    private fun display(project: com.intellij.openapi.project.Project, summary: String) {
        object : DialogWrapper(project) {
            init { title = "Cookie Inspector"; init() }
            override fun createCenterPanel() = JBScrollPane(JBTextArea(summary).apply {
                isEditable = false
                lineWrap = true
                wrapStyleWord = true
                caretPosition = 0
            }).apply { preferredSize = Dimension(760, 420) }
        }.show()
    }
}
