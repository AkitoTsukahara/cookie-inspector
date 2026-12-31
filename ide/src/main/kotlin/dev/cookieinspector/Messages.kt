package dev.cookieinspector

import java.util.Locale
import java.util.ResourceBundle
import com.google.gson.JsonObject

internal fun message(key: String, locale: Locale = Locale.getDefault()): String =
    ResourceBundle.getBundle("CookieMessages", locale, MessagesMarker::class.java.classLoader, ResourceBundle.Control.getNoFallbackControl(ResourceBundle.Control.FORMAT_PROPERTIES)).getString(key)

private object MessagesMarker

internal data class Diagnostic(val rule: String, val verdict: String, val severity: String,
                               val claim: String, val basis: String, val reason: String?, val hint: String?,
                               val parsed: Boolean, val suppressed: Boolean, val exception: String?) {
    companion object {
        fun read(row: JsonObject): Diagnostic {
            fun optional(key: String) = row[key]?.takeUnless { it.isJsonNull }?.asString
            return Diagnostic(row["rule"].asString, row["verdict"].asString, row["severity"].asString,
                row["claim"].asString, row["basis"].asString, optional("reason"), optional("needs") ?: optional("fix"),
                row["parsed"].asBoolean, row["suppressed"]?.asBoolean == true, optional("exception_status"))
        }
    }
    fun render(locale: Locale = Locale.getDefault()): String {
        val bundle = ResourceBundle.getBundle("CookieMessages", locale, javaClass.classLoader, ResourceBundle.Control.getNoFallbackControl(ResourceBundle.Control.FORMAT_PROPERTIES))
        fun translated(key: String, fallback: String) = if (bundle.containsKey(key)) bundle.getString(key) else fallback
        val action = translated("help." + (reason ?: rule), hint ?: bundle.getString("review"))
        if (suppressed) return "$rule | " + bundle.getString("suppressed")
        val status = when {
            !parsed -> bundle.getString("unparsed")
            exception == "time_unknown" || exception == "expired" -> bundle.getString("inactive")
            else -> null
        }
        return listOfNotNull("static", status, rule, translated(verdict, verdict), severity, translated(claim, claim),
            basis, reason, action).joinToString(" | ")
    }
}
