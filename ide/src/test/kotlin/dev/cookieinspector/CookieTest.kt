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
    fun testCommentAndEncodedLiteral() {
        myFixture.enableInspections(CookieInspection())
        val source = """
            class Review {
                void run(String suffix) {
                    header("Set-Cookie", "sid=test%20ok; SameSite=None");
                    // header("Set-Cookie", "sid=demo; SameSite=None");
                    /* header("Set-Cookie", "sid=demo; SameSite=None"); */
                    header("Set-Cookie", "sid=demo; SameSite=None" + suffix);
                }
            }
        """.trimIndent()
        myFixture.configureByText("Review.java", source)
        val hits = myFixture.doHighlighting().filter { it.description?.contains("samesite-none-insecure") == true }
        assertEquals(listOf(source.indexOf("Set-Cookie")), hits.map { it.startOffset })
        assertEquals("Set-Cookie", source.substring(hits.single().startOffset, hits.single().endOffset))
    }

    fun testRawEncodedHeaderAndTemplate() {
        myFixture.enableInspections(CookieInspection())
        myFixture.configureByText("response.txt",
            "Set-Cookie: sid=test%20ok; SameSite=None\nSet-Cookie: sid=%s; SameSite=None")
        val hits = myFixture.doHighlighting().filter { it.description?.contains("samesite-none-insecure") == true }
        assertEquals(listOf(0), hits.map { it.startOffset })
    }

    fun testFindingTargetsAndExceptions() {
        val text = Report.render("""{"schema_version":1,"evidence":"issued","findings":[
            {"field_index":1,"name":"sid","rule":"secure-missing","severity":"high","source":"general","suppressed":true,"value":"fixture-secret"},
            {"field_index":2,"name":"sid","rule":"policy-secure","source":"policy","inactive_exception":true,"suppressed":false},
            {"field_index":3,"name":"theme","rule":"secure-missing","source":"general","suppressed":false}
        ]}""")
        assertTrue(text, "#1 sid" in text && "#2 sid" in text && "#3 theme" in text)
        assertTrue(text, "high" in text && "general" in text && "Report-only" in text)
        assertTrue(text, "suppressed" in text && "inactive exception" in text && "fixture-secret" !in text)
    }

    fun testByteAndCountLimits() {
        val prefix = "sid=fixture-secret"
        val field = prefix + "é".repeat((16_384 - prefix.length) / 2)
        assertEquals(16_384, field.toByteArray().size)
        val result = requireNotNull(Bridge.checkFields(listOf(field), null))
        assertFalse(result.toString().contains("fixture-secret"))
        assertTrue(runCatching { Bridge.checkFields(listOf(field + "x"), null) }.exceptionOrNull() is InputLimit)
        assertTrue(runCatching { Bridge.checkFields(List(257) { prefix }, null) }.exceptionOrNull() is InputLimit)
        myFixture.enableInspections(CookieInspection())
        myFixture.configureByText("large.txt", "Set-Cookie: " + field + "x")
        val match = myFixture.doHighlighting().first { it.description?.contains("input limit exceeded") == true }
        assertEquals("Set-Cookie", myFixture.file.text.substring(match.startOffset, match.endOffset))
        assertFalse(match.description.orEmpty().contains("fixture-secret"))
    }
}
