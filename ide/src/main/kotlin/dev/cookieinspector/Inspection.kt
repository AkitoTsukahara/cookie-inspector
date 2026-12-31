package dev.cookieinspector

import com.intellij.codeInsight.completion.*
import com.intellij.lang.annotation.AnnotationHolder
import com.intellij.lang.annotation.ExternalAnnotator
import com.intellij.lang.annotation.HighlightSeverity
import com.intellij.codeInspection.ex.ExternalAnnotatorBatchInspection
import com.intellij.openapi.progress.ProgressManager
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
                        val unknown: Boolean, val violation: Boolean = false, val states: Set<String> = emptySet(), val suppressedOnly: Boolean = false)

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

// Only this short-lived input contains literals. Never put it in a cache or result.
internal class Revision(file: PsiFile) {
    private val project = file.project
    private val virtual = file.virtualFile
    private val path = virtual.path
    private val document = file.viewProvider.document
    private val stamp = document?.modificationStamp
    private val disk = virtual.modificationStamp
    private val policies = policyGeneration.get()
    fun current() = !project.isDisposed && virtual.isValid && virtual.path == path &&
        virtual.modificationStamp == disk && document?.modificationStamp == stamp &&
        policyGeneration.get() == policies
}

internal class Checked(val revision: Revision, val hits: List<Hit>)

private fun failure(code: String, range: TextRange = TextRange.EMPTY_RANGE, info: String = "") =
    listOf(Hit(range, "UNKNOWN | " + message(code) + " " + info, setOf(code), true))

private fun policyRange(text: String, number: Int): TextRange {
    var start = 0
    repeat((number-1).coerceAtLeast(0)) {
        val newline = text.indexOf('\n', start)
        if (newline < 0) return TextRange.EMPTY_RANGE
        start = newline + 1
    }
    val line = text.substring(start).substringBefore('\n')
    val key = Regex("""^[ \t]*([A-Za-z_][A-Za-z_0-9-]*)\s*=""").find(line)?.groups?.get(1)
    return if (key != null && key.value in keys.values.flatten())
        TextRange(start + key.range.first, start + key.range.last + 1)
    else TextRange(start, start)
}

private class Obsolete : RuntimeException()

internal class Work(
    val revision: Revision,
    private val literals: List<Pair<TextRange,String>>,
    private val config: Boolean,
    private val policy: String?,
    private val label: String,
    private val error: String? = null
) {
    fun evaluate(): Checked {
        // IntelliJ's test fixture invokes external passes inline on the test EDT.
        val app = com.intellij.openapi.application.ApplicationManager.getApplication()
        check(app.isUnitTestMode || !app.isReadAccessAllowed)
        val anchor = literals.firstOrNull()?.first ?: TextRange.EMPTY_RANGE
        fun check() {
            ProgressManager.checkCanceled()
            if (!revision.current()) throw Obsolete()
        }
        val hits = try {
            check()
            if (error != null) return Checked(revision, failure(error, anchor, label))
            val rows = Bridge.checkFields(literals.map { it.second }, policy, ::check)
            check()
            literals.zip(rows).mapNotNull { (literal, messages) ->
                if (messages.isEmpty()) null else Hit(literal.first,
                    messages.joinToString(" • ") { it.render() } + " | " + label,
                    messages.map { it.rule }.toSet(), messages.any { !it.parsed || (!it.suppressed && it.verdict == "unknown") },
                    messages.any { it.parsed && !it.suppressed && it.verdict == "violation" },
                    messages.mapNotNull {
                        when {
                            !it.parsed -> "unparsed"
                            it.suppressed -> "suppressed"
                            it.exception != null -> "inactive"
                            else -> null
                        }
                    }.toSet(), messages.all { it.suppressed })
            }
        } catch (_: Obsolete) { emptyList() }
        catch (e: ProcessCanceledException) { throw e }
        catch (e: CancellationException) { throw e }
        catch (_: InputLimit) { failure("limit", anchor, label) }
        catch (e: Failure) {
            val range = if (config && e.code == "policy") policyRange(policy.orEmpty(), e.line) else anchor
            failure(e.code, range, "$label ${e.detail} #${e.line}")
        } catch (_: Exception) { failure("failed", anchor) }
        return Checked(revision, hits)
    }
}

internal fun capture(file: PsiFile): Work? {
    if (!file.isPhysical || file.virtualFile == null || !file.isValid) return null
    val revision = Revision(file)
    val config = file.name == POLICY
    if (file.textLength > LIMIT) return Work(revision, emptyList(), config, null, "", "size")
    val literals = if (config) emptyList() else extractLiterals(file)
    if (!config && literals.isEmpty()) return null
    return try {
        val (policy, label) = policyFor(file)
        if ((policy?.textLength ?: 0) > LIMIT) Work(revision, literals, config, null, label, "size")
        else Work(revision, literals, config, policy?.text, label)
    } catch (e: Failure) { Work(revision, literals, config, null, "", e.code) }
}

class CookieInspection : LocalInspectionTool(), ExternalAnnotatorBatchInspection {
    override fun getShortName() = "CookieInspector"

    // The default annotation converter discards zero-width policy errors.
    // Preserve those positions without exporting any untrusted key into inspection XML.
    override fun checkFile(file: PsiFile, context: GlobalInspectionContext,
                           manager: InspectionManager): Array<ProblemDescriptor> {
        val work = com.intellij.openapi.application.ReadAction.nonBlocking<Work?> {
            capture(file)
        }.executeSynchronously() ?: return emptyArray()
        val result = work.evaluate()
        return com.intellij.openapi.application.ReadAction.nonBlocking<Array<ProblemDescriptor>> {
            if (!file.isValid || !result.revision.current()) emptyArray()
            else result.hits.map { hit ->
                manager.createProblemDescriptor(file, hit.range, hit.text,
                    if (hit.suppressedOnly) ProblemHighlightType.INFORMATION
                    else if (hit.violation) ProblemHighlightType.GENERIC_ERROR_OR_WARNING
                    else ProblemHighlightType.WEAK_WARNING, false)
            }.toTypedArray()
        }.executeSynchronously()
    }
}

internal class CookieAnnotator : ExternalAnnotator<Work, Checked>() {
    override fun getPairedBatchInspectionShortName() = "CookieInspector"
    override fun collectInformation(file: PsiFile) = capture(file)
    override fun collectInformation(file: PsiFile, editor: com.intellij.openapi.editor.Editor, hasErrors: Boolean) = capture(file)
    override fun doAnnotate(collectedInfo: Work): Checked {
        return collectedInfo.evaluate()
    }
    override fun apply(file: PsiFile, annotationResult: Checked, holder: AnnotationHolder) {
        if (!file.isValid || !annotationResult.revision.current()) return
        for (hit in annotationResult.hits) {
            val severity = when {
                hit.suppressedOnly -> HighlightSeverity.INFORMATION
                hit.violation -> HighlightSeverity.WARNING
                else -> HighlightSeverity.WEAK_WARNING
            }
            holder.newAnnotation(severity, hit.text).range(hit.range).create()
        }
    }
}

internal val ruleIds by lazy {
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
