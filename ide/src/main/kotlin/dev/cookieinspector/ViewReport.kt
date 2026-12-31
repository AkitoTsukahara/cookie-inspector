package dev.cookieinspector

import com.google.gson.JsonObject
import com.google.gson.JsonParser
import com.intellij.openapi.actionSystem.*
import com.intellij.openapi.ui.DialogWrapper
import com.intellij.ui.components.JBScrollPane
import com.intellij.ui.components.JBTextArea
import java.awt.Dimension
import com.intellij.openapi.progress.*

internal class ReportLimit : IllegalArgumentException("Report limit exceeded")

internal object Report {
    const val MAX_BYTES = 4 * 1024 * 1024
    private val gates = setOf("threshold", "unknown", "policy_violation", "new_violation", "weakened")
    private val statuses = setOf("active", "expired", "time_unknown")

    private fun JsonObject.cookieName(): String {
        val value = get("name")?.takeIf { it.isJsonPrimitive && it.asJsonPrimitive.isString }?.asString ?: return "—"
        if (value.isEmpty() || value.any { it in "=;,?#@" || it.isWhitespace() || it.isISOControl() }) return "—"
        return if (value.length > 180) value.take(179) + "…" else value
    }

    private fun StringBuilder.ci(root: JsonObject) {
        val ci = root.get("ci")?.takeIf { it.isJsonObject }?.asJsonObject
        val failed = ci?.get("failed")?.takeIf { it.isJsonPrimitive && it.asJsonPrimitive.isBoolean }?.asBoolean
        val reasons = ci?.get("reasons")?.takeIf { it.isJsonArray }?.asJsonArray
        if (failed == null || reasons == null || reasons.size() > gates.size || failed != (reasons.size() > 0)) {
            appendLine("CI | UNKNOWN")
            return
        }
        val codes = reasons.map { if (it.isJsonPrimitive && it.asString in gates) it.asString else "UNKNOWN" }
        appendLine(if (failed) "CI | FAIL | " + codes.joinToString() else "CI | PASS")
    }

    private fun JsonObject.field(key: String) = get(key)?.takeIf { it.isJsonPrimitive }?.asString
        ?.let { if (it.length > 180) it.take(179) + "…" else it }?.replace(Regex("[\\p{Cntrl}]"), " ") ?: "—"

    fun render(input: String): String {
        if (input.length > MAX_BYTES || input.toByteArray().size > MAX_BYTES) throw ReportLimit()
        val root = JsonParser.parseString(input).asJsonObject
        require(root["schema_version"]?.toString() == "1")
        val rows = listOf("findings", "suppressions", "changes", "blockers", "entries", "unresolved")
            .sumOf { root.get(it)?.takeIf { a -> a.isJsonArray }?.asJsonArray?.size() ?: 0 }
        if (rows > 8192) throw ReportLimit()
        return buildString {
            if (root.has("findings") || root.has("changes")) ci(root)
            when {
                root.has("findings") -> {
                    appendLine("Evidence: " + root.field("evidence"))
                    if (root.field("complete") == "false") {
                        val rejected = root.field("rejected_count").toIntOrNull() ?: "—"
                        appendLine("UNKNOWN | " + message("partial") + " ($rejected)")
                    }
                    if (!root.has("suppressions")) appendLine("Exceptions | UNKNOWN")
                    else for (entry in root.getAsJsonArray("suppressions")) with(entry.asJsonObject) {
                        val id = field("rule").takeIf { it in ruleIds } ?: "UNKNOWN"
                        val matches = field("matches").toIntOrNull()?.takeIf { it >= 0 }
                        val status = field("status").takeIf { it in statuses } ?: "UNKNOWN"
                        val applied = when {
                            matches == null || status == "UNKNOWN" -> "UNKNOWN"
                            matches == 0 -> "unmatched"
                            status == "active" -> message("suppressed")
                            else -> message("inactive")
                        }
                        appendLine("Exception | $id | $status | $applied | " + (matches ?: "—"))
                    }
                    for (item in root.getAsJsonArray("findings")) with(item.asJsonObject) {
                        val index = field("field_index").toIntOrNull()?.takeIf { it > 0 }
                        val line = field("line").toIntOrNull()?.takeIf { it > 0 }
                        val target = (index?.let { "#$it" } ?: "Field unknown") + (line?.let { " (L$it)" } ?: "")
                        val name = cookieName()
                        val rejected = index != null && index <= (root.getAsJsonArray("cookies")?.size() ?: 0)
                            && root.getAsJsonArray("cookies")[index - 1].isJsonNull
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
                        if (rejected) appendLine(message("unparsed"))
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
                        appendLine(listOf(group.field("evidence"), group.cookieName(), field("change"), field("subject"), field("reason")).joinToString(" | "))
                    }
                }
                root.has("entries") -> {
                    appendLine("Inventory")
                    for (item in root.getAsJsonArray("entries")) with(item.asJsonObject) {
                        val group = getAsJsonObject("group")
                        appendLine(listOf(group.field("evidence"), group.cookieName(), group.field("purpose"), field("count")).joinToString(" | "))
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
        val tooLarge = document != null && document.textLength > Report.MAX_BYTES
        val input = document?.takeUnless { tooLarge }?.immutableCharSequence
        object : Task.Backgroundable(project, "Cookie Inspector", true) {
            var summary = ""
            override fun run(indicator: ProgressIndicator) {
                summary = try {
                    if (tooLarge) throw ReportLimit()
                    Report.render(requireNotNull(input).toString())
                } catch (_: ReportLimit) {
                    "UNKNOWN | " + message("reportLimit")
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
