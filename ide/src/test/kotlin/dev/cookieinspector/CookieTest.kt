package dev.cookieinspector

import com.intellij.testFramework.fixtures.BasePlatformTestCase
import java.util.concurrent.CancellationException

class CookieTest : BasePlatformTestCase() {
    fun testLiteralAndUnknown() {
        myFixture.enableInspections(CookieInspection())
        myFixture.configureByText("response.txt", "Set-Cookie: sid=synthetic-secret; SameSite=None")
        val highlights = myFixture.doHighlighting()
        for (hit in highlights.filter { it.description?.contains("samesite-none-insecure") == true }) {
            assertEquals("Set-Cookie", myFixture.file.text.substring(hit.startOffset, hit.endOffset))
        }
        val messages = highlights.mapNotNull { it.description }.joinToString()
        assertTrue(messages, messages.contains("samesite-none-insecure"))
        assertTrue(messages, messages.contains("UNKNOWN"))
        assertFalse(messages.contains("synthetic-secret"))
    }

    fun testPolicy() {
        myFixture.enableInspections(CookieInspection())
        myFixture.configureByText("cookie-inspector.toml", "version = 0")
        assertTrue(myFixture.doHighlighting().any { it.description?.contains("Invalid cookie-inspector.toml") == true })
    }

    fun testStaticHeaderAndPolicy() {
        myFixture.addFileToProject("cookie-inspector.toml", """
            version = 1
            [[cookie]]
            match = "sid"
            purpose = "session"
            [cookie.require]
            secure = true
        """.trimIndent())
        myFixture.enableInspections(CookieInspection())
        myFixture.configureByText("server.txt", """reply.header("Set-Cookie", "sid=demo; SameSite=Lax")""")
        assertTrue(myFixture.doHighlighting().any { it.description?.contains("policy-secure") == true })
    }

    fun testCompletion() {
        myFixture.configureByText("cookie-inspector.toml", "s<caret>")
        myFixture.completeBasic()
        assertTrue(myFixture.lookupElementStrings.orEmpty().contains("secure"))
    }

    fun testReport() {
        val text = Report.render("""{"schema_version":1,"evidence":"issued","findings":[{"rule":"secure-missing","basis":"ASVS","value":"synthetic-secret"}]}""")
        assertTrue("issued" in text && "ASVS" in text && "synthetic-secret" !in text)
        assertTrue("stored" in Report.render("""{"schema_version":1,"entries":[{"group":{"evidence":"stored"}}],"unresolved":[]}"""))
        assertTrue("weakened" in Report.render("""{"schema_version":1,"blockers":[],"changes":[{"change":"weakened","group":{"evidence":"issued"}}]}"""))
    }

    fun testFailureAndCancellation() {
        assertTrue(runCatching { Bridge.exchange("bad".toByteArray()) }.isFailure)
        assertTrue(runCatching { Bridge.exchange("{}".toByteArray(), 0) }.isFailure)
        var calls = 0
        val failure = runCatching {
            Bridge.exchange("{}".toByteArray()) { if (++calls >= 2) throw CancellationException() }
        }.exceptionOrNull()
        assertTrue(failure is CancellationException)
    }

    fun testSharedReleaseContract() {
        val contract = com.google.gson.JsonParser.parseString(
            requireNotNull(javaClass.getResourceAsStream("/contract.json")).bufferedReader().use { it.readText() }
        ).asJsonObject
        val cases = contract.getAsJsonArray("cases").map { it.asJsonObject }
        val results = requireNotNull(Bridge.checkFields(cases.map { it["field"].asString }, contract["policy"].asString))
        for ((case, messages) in cases.zip(results)) {
            val ids = messages.map { it.split(" | ")[1] }
            val expected = case["rules"].asJsonArray.map { it.asString }
            assertTrue(ids.containsAll(expected))
            if (expected.isEmpty()) assertTrue(ids.isEmpty())
            assertFalse(messages.joinToString().contains("fixture-secret"))
        }
        assertTrue(Report.render(contract["diff"].toString()).contains("weakened | secure"))
    }
}
