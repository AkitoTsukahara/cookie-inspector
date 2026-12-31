package dev.cookieinspector

import com.intellij.testFramework.fixtures.BasePlatformTestCase
import java.util.concurrent.CancellationException

class CookieTest : BasePlatformTestCase() {
    private fun analyze(file: com.intellij.psi.PsiFile) = capture(file)?.evaluate()?.hits.orEmpty()

    fun testRevisionRejectsObsoleteResults() {
        val policy = myFixture.addFileToProject(POLICY, "version=1")
        val source = myFixture.addFileToProject("edit.txt","Set-Cookie: sid=fixture-secret")
        val old = requireNotNull(capture(source))
        fun edit(action: () -> Unit) {
            com.intellij.openapi.command.WriteCommandAction.runWriteCommandAction(project) { action() }
            com.intellij.psi.PsiDocumentManager.getInstance(project).commitAllDocuments()
        }
        edit { policy.viewProvider.document!!.setText("version=2") }
        assertFalse(old.revision.current())
        assertTrue(old.evaluate().hits.isEmpty())
        val next = requireNotNull(capture(source))
        edit { source.viewProvider.document!!.setText("Set-Cookie: sid=demo") }
        assertFalse(next.revision.current())
        val last = requireNotNull(capture(source))
        edit { source.delete() }
        assertFalse(last.revision.current())
    }

    fun testLiteralAndUnknown() {
        assertTrue(com.intellij.lang.ExternalLanguageAnnotators.INSTANCE.allForLanguageOrAny(com.intellij.openapi.fileTypes.PlainTextLanguage.INSTANCE).any { it is CookieAnnotator })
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
        assertTrue(myFixture.doHighlighting().any { it.description?.contains("cookie-inspector.toml") == true })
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
        assertTrue(candidates("[[suppress]]\nrule = \"").contains("domain-broad"))
        assertTrue(candidates("[[rule]]\nid = \"").contains("policy-lifetime"))
        myFixture.configureByText("cookie-inspector.toml", "[[cookie]]\n[cookie.require]\ns<caret>")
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
            Bridge.exchange("{}".toByteArray()) { if (++calls >= 3) throw CancellationException() }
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
            val ids = messages.map { it.rule }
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
        val match = myFixture.doHighlighting().first { it.description?.contains(message("limit")) == true }
        assertEquals("Set-Cookie", myFixture.file.text.substring(match.startOffset, match.endOffset))
        assertFalse(match.description.orEmpty().contains("fixture-secret"))
    }

    fun testNearestPolicyAndRefresh() {
        myFixture.enableInspections(CookieInspection())
        val source = myFixture.addFileToProject("service/src/response.txt", "Set-Cookie: sid=fixture-secret; SameSite=Lax")
        myFixture.configureFromExistingVirtualFile(source.virtualFile)
        fun text() = myFixture.doHighlighting().mapNotNull { it.description }.joinToString()
        assertTrue(text().contains(message("none")))
        val root = myFixture.addFileToProject(POLICY, "version=0")
        assertTrue(text().contains("../../" + POLICY))
        val local = myFixture.addFileToProject("service/" + POLICY, "version=1")
        assertFalse(text().contains(message("policy")))
        com.intellij.openapi.command.WriteCommandAction.runWriteCommandAction(project) {
            local.viewProvider.document!!.setText("version=0")
        }
        com.intellij.psi.PsiDocumentManager.getInstance(project).commitAllDocuments()
        assertTrue(text().contains(message("policy")))
        com.intellij.openapi.command.WriteCommandAction.runWriteCommandAction(project) { local.delete(); root.delete() }
        assertTrue(text().contains(message("none")))
        val hit = analyze(source).single()
        val row = ResultRow(source.virtualFile,"service/src/response.txt",hit.range.startOffset,hit.rules,hit.unknown)
        assertTrue(row.accepts("src","secure-missing",true))
        assertFalse(row.accepts("other","",false))
        assertFalse(row.toString().contains("fixture-secret"))
        com.intellij.openapi.command.WriteCommandAction.runWriteCommandAction(project) {
            myFixture.editor.document.setText("Set-Cookie: sid=demo; Secure; HttpOnly; SameSite=Lax")
        }
        assertFalse(text().contains("secure-missing"))
    }

    fun testSectionsAndPositions() {
        assertTrue("owner" in candidates("[[cookie]]\n"))
        assertFalse("secure" in candidates("[[cookie]]\n"))
        assertTrue("rule" in candidates("[[suppress]]\n"))
        assertTrue("session" in candidates("[[cookie]]\npurpose='"))
        assertTrue("true" in candidates("[cookie.require]\nsecure="))
        val config = "version=1\n[[suppress]]\nrule='secure-missing'\ncookie='sid'\nreason='fixture-secret'\nexpires='bad'"
        myFixture.configureByText(POLICY,config)
        val hit = analyze(myFixture.file).single()
        assertEquals("expires",hit.range.substring(config))
        assertFalse(hit.text.contains("fixture-secret"))
        for (invalid in listOf("typo=42","version=2")) {
            myFixture.configureByText(POLICY,"version=1\n$invalid")
            assertEquals(10,analyze(myFixture.file).single().range.startOffset)
        }
    }

    fun testLocalesAndUnavailable() {
        val d = Bridge.checkFields(listOf("sid=fixture-secret; SameSite=None"),null).single()
            .first { it.rule == "samesite-none-insecure" }
        for (locale in listOf(java.util.Locale.ENGLISH,java.util.Locale.JAPANESE)) {
            assertTrue(d.render(locale).contains("samesite-none-insecure | "))
            assertTrue(d.render(locale).contains("high"))
            assertFalse(d.render(locale).contains("fixture-secret"))
        }
        assertFalse(d.render(java.util.Locale.ENGLISH) == d.render(java.util.Locale.JAPANESE))
        assertEquals("unsupported",(runCatching { Bridge.resource("none","none","none") }.exceptionOrNull() as Failure).code)
        assertEquals("timeout",(runCatching { Bridge.exchange("{}".toByteArray(),0) }.exceptionOrNull() as Failure).code)
        for (bad in listOf("{","{}", """{"schema_version":2,"findings":[]}""", """{"schema_version":1}""")) {
            assertTrue(runCatching { Report.render(bad) }.isFailure)
        }
        for (n in listOf(262144,262145)) {
            myFixture.configureByText("big.txt","Set-Cookie: sid=demo\n".padEnd(n))
            assertEquals(n>262144,analyze(myFixture.file).single().rules.contains("size"))
        }
    }

    fun testConcurrentFilesAndReport() {
        val pool = java.util.concurrent.Executors.newFixedThreadPool(6)
        fun helpers() = ProcessHandle.current().children().use { children ->
            children.filter { it.info().command().orElse("").contains("cookie-inspector-ide") }.count()
        }
        try {
            val start = System.nanoTime()
            val pending = (1..12).map {
                pool.submit<Int> { Bridge.checkFields(List(100) { "sid=fixture-secret; SameSite=None" }, null).size }
            }
            var peak = 0L
            while (pending.any { !it.isDone }) {
                peak = maxOf(peak,helpers())
                Thread.sleep(5)
            }
            assertTrue(pending.all { it.get() == 100 })
            assertTrue(peak <= 2)
            val elapsed = (System.nanoTime()-start)/1000000
            val json = """{"schema_version":1,"evidence":"static","findings":[""" +
                List(1000) { """{"rule":"secure-missing","severity":"medium"}""" }.joinToString() + "]}"
            val time = kotlin.system.measureTimeMillis { assertTrue(Report.render(json).contains("secure-missing")) }
            println("12 files in ${elapsed}ms, peak $peak helpers, 1000 report rows in ${time}ms")
        } finally { pool.shutdownNow() }
        assertEquals(0L, helpers())
    }

    fun testStaticClaimsAndLifetime() {
        val policy = "version=1\n[[cookie]]\nmatch='sid'\npurpose='session'\n[cookie.require]\nmax_lifetime='1h'"
        val rows = Bridge.checkFields(listOf("sid=fixture-secret; SameSite=None", "sid=demo; Max-Age=bad",
            "sid=demo; Expires=01 Jan 70 00:00:00 GMT", "sid=demo; Max-Age=3601"),policy)
        assertTrue(rows.flatten().none { it.claim == "observed" })
        assertTrue(rows[0].none { it.rule == "policy-lifetime" })
        assertTrue(rows[0].any { it.claim == "predicted" })
        assertTrue(rows[1].any { it.reason == "invalid_expiry" })
        assertTrue(rows[2].any { it.reason == "time_unknown" })
        assertTrue(rows[3].any { it.rule == "policy-lifetime" && it.verdict == "violation" })
        val static = rows[0].first { it.claim == "static" }
        for (locale in listOf(java.util.Locale.JAPANESE,java.util.Locale.ENGLISH)) {
            assertTrue(static.render(locale).contains(message("static",locale)))
        }
        val old = Report.render("""{"schema_version":1,"evidence":"static","findings":[{"claim":"observed"}]}""")
        assertFalse(old.contains("observed"))
        val partial = Report.render("""{"schema_version":1,"complete":false,"findings":[{"line":3}]}""")
        assertTrue("L3" in partial && message("partial") in partial)
    }

    fun testReportBudgetsAndGateDetails() {
        val base = """{"schema_version":1,"findings":[],"evidence":"static"}"""
        for (n in listOf(Report.MAX_BYTES - 1, Report.MAX_BYTES, Report.MAX_BYTES + 1)) {
            val outcome = runCatching { Report.render(base.padEnd(n)) }
            if (n <= Report.MAX_BYTES) assertTrue("CI | UNKNOWN" in outcome.getOrThrow())
            else assertTrue(outcome.exceptionOrNull() is ReportLimit)
        }
        val below = """{"schema_version":1,"findings":[""" + List(1024) {
            """{"name":"s:id","rule":"secure-missing","basis":"${"A".repeat(2200)}"}"""
        }.joinToString() + "]}"
        assertTrue(below.length > 2_097_152)
        assertEquals(1024,Report.render(below).lines().count { "secure-missing" in it })
        val wide = """{"schema_version":1,"findings":[],"unused":"あ"}"""
        assertTrue(runCatching { Report.render(wide.padEnd(Report.MAX_BYTES)) }.exceptionOrNull() is ReportLimit)
        val many = """{"schema_version":1,"findings":[""" + List(8193) { "{}" }.joinToString() + "]}"
        assertTrue(runCatching { Report.render(many) }.exceptionOrNull() is ReportLimit)
        val text = Report.render("""{"schema_version":1,"complete":false,"rejected_count":1,
          "ci":{"failed":true,"reasons":["threshold","unknown","fixture-secret"]},
          "suppressions":[{"rule":"secure-missing","matches":0,"status":"active"},
          {"rule":"policy-secure","matches":1,"status":"time_unknown"}],
          "findings":[{"name":"s:id","value":"fixture-secret"},{"name":"sid=fixture-secret"}]}""")
        assertTrue(text, "s:id" in text && "fixture-secret" !in text && "CI | FAIL | threshold, unknown" in text)
        assertTrue(text, "unmatched" in text && message("inactive") in text && message("partial") in text)
        val diff = Report.render("""{"schema_version":1,"changes":[],"blockers":[],"ci":{"failed":false,"reasons":[]}}""")
        assertTrue("CI | PASS" in diff)
    }

    fun testStaticExceptionStatesAndRejectedInput() {
        val config = "version=1\n[[suppress]]\nrule='samesite-none-insecure'\ncookie='s:id'\nreason='fixture-secret'"
        myFixture.addFileToProject(POLICY,config)
        val field = "s:id=fixture-secret; SameSite=None"
        val file = myFixture.addFileToProject("status.txt","Set-Cookie: $field\nSet-Cookie: Cookie:sid=fixture-secret")
        myFixture.enableInspections(CookieInspection())
        myFixture.configureFromExistingVirtualFile(file.virtualFile)
        val annotations = myFixture.doHighlighting().mapNotNull { it.description }.joinToString()
        assertTrue(message("suppressed") in annotations && message("unparsed") in annotations)
        assertFalse("fixture-secret" in annotations)
        val hits = analyze(file)
        assertEquals(2,hits.size)
        assertTrue("suppressed" in hits[0].states)
        assertTrue(hits[1].unknown && "unparsed" in hits[1].states)
        for(hit in hits) {
            assertEquals("Set-Cookie",hit.range.substring(file.text))
            assertFalse(hit.text.contains("fixture-secret"))
            val row = ResultRow(file.virtualFile,"status.txt",hit.range.startOffset,hit.rules,hit.unknown,states=hit.states)
            assertTrue(message(hit.states.single()) in row.toString())
        }
        val timed = Bridge.checkFields(listOf(field),config+"\nexpires='2030-01-01'").single()
        assertTrue(timed.any { !it.suppressed && it.exception=="time_unknown" && message("inactive") in it.render() })
    }
}
