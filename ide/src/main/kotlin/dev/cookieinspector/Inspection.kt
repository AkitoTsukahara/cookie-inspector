package dev.cookieinspector

import com.intellij.codeInsight.completion.*
import com.intellij.codeInsight.lookup.LookupElementBuilder
import com.intellij.codeInspection.*
import com.intellij.openapi.progress.ProcessCanceledException
import com.intellij.openapi.util.TextRange
import com.intellij.psi.*
import com.intellij.psi.util.PsiTreeUtil
import java.util.concurrent.CancellationException

private const val POLICY = "cookie-inspector.toml"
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

class CookieInspection : LocalInspectionTool() {
    override fun buildVisitor(holder: ProblemsHolder, isOnTheFly: Boolean): PsiElementVisitor =
        object : PsiElementVisitor() {
            override fun visitFile(file: PsiFile) {
                if (!file.isPhysical || file.textLength == 0 || file.textLength > LIMIT) return
                val isPolicy = file.name == POLICY
                val literals = if (isPolicy) emptyList() else extractLiterals(file)
                if (!isPolicy && literals.isEmpty()) return
                fun unknown(message: String) = holder.registerProblem(file, message,
                    ProblemHighlightType.WEAK_WARNING, literals.firstOrNull()?.first ?: TextRange(0, 1))
                val policy = if (isPolicy) file else file.containingDirectory?.findFile(POLICY)
                if ((policy?.textLength ?: 0) > LIMIT) return unknown("UNKNOWN | Policy too large")
                try {
                    val rows = Bridge.checkFields(literals.map { it.second }, policy?.text)
                        ?: return unknown("UNKNOWN | Invalid cookie-inspector.toml policy")
                    literals.zip(rows).forEach { (literal, messages) ->
                        if (messages.isNotEmpty()) {
                            val level = if (messages.any { "Violation" in it })
                                ProblemHighlightType.GENERIC_ERROR_OR_WARNING else ProblemHighlightType.WEAK_WARNING
                            holder.registerProblem(file, messages.joinToString(" • "), level,
                                literal.first)
                        }
                    }
                } catch (e: ProcessCanceledException) { throw e }
                catch (e: CancellationException) { throw e }
                catch (_: InputLimit) { unknown("UNKNOWN | Cookie Inspector input limit exceeded") }
                catch (_: Exception) { unknown("UNKNOWN | Cookie Inspector engine unavailable") }
            }
        }
}

class PolicyCompletion : CompletionContributor() {
    override fun fillCompletionVariants(parameters: CompletionParameters, result: CompletionResultSet) {
        if (parameters.originalFile.name != POLICY) return
        listOf("version", "default_mode", "[[cookie]]", "match", "origin", "purpose",
            "[cookie.require]", "secure", "http_only", "same_site", "domain", "host_only",
            "partitioned", "prefix", "path", "max_lifetime", "[[suppress]]", "reason", "expires")
            .forEach { result.addElement(LookupElementBuilder.create(it)) }
    }
}
