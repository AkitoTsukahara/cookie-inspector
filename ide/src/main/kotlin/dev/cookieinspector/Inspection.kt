package dev.cookieinspector

import com.intellij.codeInsight.completion.*
import com.intellij.codeInsight.lookup.LookupElementBuilder
import com.intellij.codeInspection.*
import com.intellij.openapi.progress.ProcessCanceledException
import com.intellij.openapi.util.TextRange
import com.intellij.psi.*
import com.intellij.psi.util.PsiTreeUtil
import java.util.concurrent.CancellationException

internal const val POLICY = "cookie-inspector.toml"
private const val LIMIT = 262144
private val field = Regex("""(?im)^[ \t]*Set-Cookie:[ \t]*([^\r\n]+)|(["'])Set-Cookie\2[ \t]*[:,][ \t]*(["'])([^"'\r\n]+)\3\s*+(?=[,;)}]|\z)""")
private val unencodedPercent = Regex("""%(?![0-9a-fA-F]{2})""")

// Without a language plugin, skip comments in Java-like text while respecting quoted strings.
private val token = Regex("""//[^\r\n]*|/\*[\s\S]*?(?:\*/|\z)|"(?:[^"\\\r\n]++|\\.)*+"|'(?:[^'\\\r\n]++|\\.)*+'""")

private fun extractLiterals(file: PsiFile): List<Pair<TextRange, String>> {
    val text = file.text
    val comments = if (file is PsiPlainTextFile && file.virtualFile?.extension in
        setOf("java", "kt", "kts", "js", "ts", "jsx", "tsx")) {
        token.findAll(text).filter { text[it.range.first] == '/' }.iterator()
    } else emptySequence<MatchResult>().iterator()
    fun nextComment() = if (comments.hasNext()) comments.next() else null
    var comment = nextComment()
    return field.findAll(text).mapNotNull { match ->
        val start = match.range.first + match.value.indexOf("Set-Cookie", ignoreCase = true)
        while ((comment?.range?.last ?: Int.MAX_VALUE) < start) {
            comment = nextComment()
        }
        if (comment?.range?.contains(start) == true ||
            PsiTreeUtil.getParentOfType(file.findElementAt(start), PsiComment::class.java, false) != null
        ) return@mapNotNull null
        val content = requireNotNull(match.groups[1] ?: match.groups[4]).value
        if (content.any { it in "{}$\\" } || unencodedPercent.containsMatchIn(content)) return@mapNotNull null
        // IDEA exports highlighted_element verbatim. Only highlight the header name.
        TextRange(start, start + "Set-Cookie".length) to content
    }.take(257).toList()
}

internal data class Hit(val range: TextRange, val text: String, val rules: Set<String>,
                        val unknown: Boolean, val violation: Boolean = false)

private fun policyFor(file: PsiFile): Pair<PsiFile?, String> {
    if (file.name == POLICY) return file to POLICY
    val index = com.intellij.openapi.roots.ProjectFileIndex.getInstance(file.project)
    val root = index.getContentRootForFile(file.virtualFile) ?: return null to message("outside")
    var dir = file.virtualFile.parent
    var prefix = ""
    while (dir != null && index.getContentRootForFile(dir) == root) {
        val candidate = dir.findChild(POLICY)
        if (candidate != null) {
            if (candidate.canonicalFile != candidate || candidate.isDirectory || !index.isInContent(candidate))
                throw Failure("unreadable")
            return (file.manager.findFile(candidate) ?: throw Failure("unreadable")) to prefix + POLICY
        }
        if (dir == root) break
        prefix += "../"
        dir = dir.parent
    }
    return null to message("none")
}

internal fun analyze(file: PsiFile): List<Hit> {
    if (!file.isPhysical || file.virtualFile == null) return emptyList()
    val config = file.name == POLICY
    // Never export an arbitrary first character from an unchecked file.
    fun failure(code: String, range: TextRange = TextRange.EMPTY_RANGE, info: String = "") =
        listOf(Hit(range, "UNKNOWN | " + message(code) + " " + info, setOf(code), true))
    if (file.textLength > LIMIT) return failure("size")
    val literals = if (config) emptyList() else extractLiterals(file)
    if (!config && literals.isEmpty()) return emptyList()
    val anchor = literals.firstOrNull()?.first ?: TextRange.EMPTY_RANGE
    var source = ""
    try {
        val (policy, label) = policyFor(file)
        source = label
        if ((policy?.textLength ?: 0) > LIMIT) return failure("size", anchor, label)
        val rows = Bridge.checkFields(literals.map { it.second }, policy?.text)
        return literals.zip(rows).mapNotNull { (literal, messages) ->
            if (messages.isEmpty()) null else Hit(literal.first,
                messages.joinToString(" • ") { it.render() } + " | " + label,
                messages.map { it.rule }.toSet(), messages.any { it.verdict == "unknown" },
                messages.any { it.verdict == "violation" })
        }
    } catch (e: ProcessCanceledException) { throw e }
    catch (e: CancellationException) { throw e }
    catch (_: InputLimit) { return failure("limit", anchor, source) }
    catch (e: Failure) {
        val range = if (config && e.code == "policy") {
            val document = file.viewProvider.document ?: return failure(e.code)
            val start = document.getLineStartOffset((e.line-1).coerceIn(0, document.lineCount-1))
            val line = file.text.substring(start).substringBefore('\n')
            val key = Regex("""^\s*([A-Za-z_][A-Za-z_0-9-]*)\s*=""").find(line)?.groups?.get(1)
            // Only known keys may be exported verbatim by IDEA.
            if (key != null && key.value in keys.values.flatten()) TextRange(start + key.range.first, start + key.range.last + 1)
            else TextRange(start, start)
        } else anchor
        return failure(e.code, range, "$source ${e.detail} #${e.line}")
    } catch (_: Exception) { return failure("failed", anchor) }
}

class CookieInspection : LocalInspectionTool() {
    override fun buildVisitor(holder: ProblemsHolder, isOnTheFly: Boolean): PsiElementVisitor =
        object : PsiElementVisitor() {
            override fun visitFile(file: PsiFile) {
                for (hit in analyze(file)) holder.registerProblem(file, hit.text,
                    if (hit.violation) ProblemHighlightType.GENERIC_ERROR_OR_WARNING
                    else ProblemHighlightType.WEAK_WARNING, hit.range)
            }
        }
}

private val ruleIds by lazy {
    requireNotNull(PolicyCompletion::class.java.getResourceAsStream("/cookie-rules.txt")).bufferedReader().use { it.readLines() }
}

private val keys = mapOf(
    "" to listOf("version", "default_mode"),
    "[[cookie]]" to listOf("match", "origin", "purpose", "owner"),
    "[cookie.require]" to listOf("secure", "http_only", "same_site", "domain", "host_only",
        "partitioned", "prefix", "path", "max_lifetime"),
    "[[rule]]" to listOf("id", "enabled", "severity"),
    "[[suppress]]" to listOf("rule", "cookie", "reason", "expires")
)

internal fun candidates(before: String): List<String> {
    val lines = before.lines()
    val current = lines.last().substringBefore('#').trimStart()
    val section = lines.dropLast(1).lastOrNull { it.trimStart().startsWith("[") }
        ?.substringBefore('#')?.trim().orEmpty()
    val options = keys[section].orEmpty()
    if ('=' !in current) return options + listOf("[[cookie]]", "[[suppress]]", "[[rule]]") +
        if (section == "[[cookie]]") listOf("[cookie.require]") else emptyList()
    val key = current.substringBefore('=').trim()
    if (key !in options) return emptyList()
    val values = when (key) {
        "purpose" -> listOf("session", "auth-refresh", "csrf-token", "preference", "analytics", "third-party-embed", "other")
        "default_mode" -> listOf("report-only", "discovery")
        "same_site" -> listOf("Strict", "Lax", "None")
        "enabled","secure","http_only","host_only","partitioned" -> return listOf("true","false")
        "severity" -> listOf("info", "low", "medium", "high", "critical")
        "rule", "id" -> ruleIds
        else -> emptyList()
    }
    val rhs = current.substringAfter('=').trim()
    return if ('"' in rhs || '\'' in rhs) values else values.map { if (key == "same_site" && !rhs.startsWith("[")) "[\"$it\"]" else "\"$it\"" }
}

class PolicyCompletion : CompletionContributor() {
    override fun fillCompletionVariants(parameters: CompletionParameters, result: CompletionResultSet) {
        if (parameters.originalFile.name != POLICY) return
        candidates(parameters.editor.document.charsSequence.subSequence(0, parameters.offset).toString())
            .forEach { result.addElement(LookupElementBuilder.create(it)) }
    }
}
