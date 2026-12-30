package dev.cookieinspector

import com.google.gson.JsonObject
import com.google.gson.JsonParser
import com.intellij.openapi.actionSystem.*
import com.intellij.openapi.ui.DialogWrapper
import com.intellij.ui.components.JBScrollPane
import com.intellij.ui.components.JBTextArea
import java.awt.Dimension

internal object Report {
    private fun JsonObject.field(key: String) = get(key)?.takeIf { it.isJsonPrimitive }?.asString
        ?.take(180)?.replace(Regex("[\\p{Cntrl}]"), " ") ?: "—"

    fun render(input: String): String {
        require(input.length <= 2_097_152)
        val root = JsonParser.parseString(input).asJsonObject
        require(root.field("schema_version") == "1")
        return buildString {
            when {
                root.has("findings") -> {
                    appendLine("Evidence: " + root.field("evidence"))
                    for (item in root.getAsJsonArray("findings")) with(item.asJsonObject) {
                        appendLine(listOf("rule", "verdict", "claim", "reason", "basis", "fix").joinToString(" | ") { field(it) })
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
        val summary = try {
            require(document != null && document.textLength <= 2_097_152)
            Report.render(document.text)
        } catch (_: Exception) { "UNKNOWN | Open a supported Cookie Inspector JSON report (up to 2 MiB)." }
        object : DialogWrapper(e.project) {
            init { title = "Cookie Inspector"; init() }
            override fun createCenterPanel() = JBScrollPane(JBTextArea(summary).apply {
                isEditable = false
                caretPosition = 0
            }).apply { preferredSize = Dimension(760, 420) }
        }.show()
    }
}
