package dev.cookieinspector

import com.google.gson.Gson
import com.google.gson.JsonParser
import com.intellij.openapi.progress.ProgressManager
import java.nio.file.Files
import java.util.concurrent.CompletableFuture
import java.util.concurrent.TimeUnit

internal class InputLimit : IllegalArgumentException("Input limit exceeded")

internal class Failure(val code: String, val line: Int = 1, val detail: String = "") : RuntimeException(code)

internal object Bridge {
    private val permits = java.util.concurrent.Semaphore(2, true)
    internal fun resource(os: String, arch: String, name: String) =
        javaClass.getResourceAsStream("/native/$os-$arch/$name") ?: throw Failure("unsupported")

    // Never look up executables in the project or on PATH.
    private val executable by lazy {
        val os = System.getProperty("os.name").substringBefore(" ").lowercase()
        val arch = System.getProperty("os.arch")
        val name = "cookie-inspector-ide" + if (os == "windows") ".exe" else ""
        val stream = resource(os, arch, name)
        stream.use {
            val dir = Files.createTempDirectory("cookie-inspector-")
            dir.toFile().deleteOnExit()
            val binary = dir.resolve(name)
            Files.copy(it, binary)
            binary.toFile().apply {
                deleteOnExit()
                check(setExecutable(true, true) || canExecute())
            }
        }
    }

    internal fun exchange(input: ByteArray, timeoutMs: Long = 5000,
                          cancel: () -> Unit = { ProgressManager.checkCanceled() }): String {
        if (input.size > 1_048_576) throw InputLimit()
        cancel()
        while (!permits.tryAcquire(20, TimeUnit.MILLISECONDS)) cancel()
        try {
            cancel()
            return run(input, timeoutMs, cancel)
        } finally {
            permits.release()
        }
    }

    private fun run(input: ByteArray, timeoutMs: Long, cancel: () -> Unit): String {
        val process = try { ProcessBuilder(executable.absolutePath)
            .directory(executable.parentFile).redirectError(ProcessBuilder.Redirect.DISCARD).start() } catch (_: java.io.IOException) { throw Failure("launch") }
        try {
            val io = CompletableFuture.supplyAsync {
                process.outputStream.use { it.write(input) }
                process.inputStream.use { it.readNBytes(2_097_153) }
            }
            val deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(timeoutMs)
            while (true) {
                cancel()
                if (System.nanoTime() >= deadline) throw Failure("timeout")
                if (process.waitFor(20, TimeUnit.MILLISECONDS)) break
            }
            check(process.exitValue() == 0)
            val data = io.get(1, TimeUnit.SECONDS)
            if (data.size > 2_097_152) throw InputLimit()
            return data.toString(Charsets.UTF_8)
        } finally {
            if (process.isAlive) process.destroyForcibly().waitFor()
        }
    }

    fun checkFields(fields: List<String>, policy: String?, cancel: () -> Unit = { ProgressManager.checkCanceled() }): List<List<Diagnostic>> {
        if (fields.size > 256 || fields.any { it.toByteArray().size > 16_384 }) throw InputLimit()
        val request = Gson().toJson(mapOf("protocol" to 3, "fields" to fields, "policy" to policy))
        val result = JsonParser.parseString(exchange(request.toByteArray(), cancel = cancel)).asJsonObject
        if (result.get("error")?.asString == "input_limit") throw InputLimit()
        check(result["protocol"].asInt == 3)
        if (result.has("error")) throw Failure("policy", result["line"].asInt, result["code"].asString)
        return result.getAsJsonArray("rows").map { row ->
            row.asJsonArray.map { Diagnostic.read(it.asJsonObject) }
        }.also { check(it.size == fields.size) }
    }
}
