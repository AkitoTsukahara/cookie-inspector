package dev.cookieinspector

import com.google.gson.Gson
import com.google.gson.JsonParser
import com.intellij.openapi.progress.ProgressManager
import java.nio.file.Files
import java.util.concurrent.CompletableFuture
import java.util.concurrent.TimeUnit

internal class InputLimit : IllegalArgumentException("Input limit exceeded")

internal object Bridge {
    // Never look up executables in the project or on PATH.
    private val executable by lazy {
        val os = System.getProperty("os.name").substringBefore(" ").lowercase()
        val arch = System.getProperty("os.arch")
        val name = "cookie-inspector-ide" + if (os == "windows") ".exe" else ""
        val stream = requireNotNull(javaClass.getResourceAsStream("/native/$os-$arch/$name"))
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
        val process = ProcessBuilder(executable.absolutePath)
            .directory(executable.parentFile).redirectError(ProcessBuilder.Redirect.DISCARD).start()
        try {
            val io = CompletableFuture.supplyAsync {
                process.outputStream.use { it.write(input) }
                process.inputStream.use { it.readNBytes(2_097_153) }
            }
            val deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(timeoutMs)
            while (true) {
                cancel()
                check(System.nanoTime() < deadline)
                if (process.waitFor(20, TimeUnit.MILLISECONDS)) break
            }
            check(process.exitValue() == 0)
            val data = io.get(1, TimeUnit.SECONDS)
            check(data.size <= 2_097_152)
            return data.toString(Charsets.UTF_8)
        } finally {
            if (process.isAlive) process.destroyForcibly()
        }
    }

    fun checkFields(fields: List<String>, policy: String?): List<List<String>>? {
        if (fields.size > 256 || fields.any { it.toByteArray().size > 16_384 }) throw InputLimit()
        val request = Gson().toJson(mapOf("fields" to fields, "policy" to policy))
        val result = JsonParser.parseString(exchange(request.toByteArray())).asJsonObject
        if (result.get("error")?.asString == "input_limit") throw InputLimit()
        if (result.has("error")) return null
        return result.getAsJsonArray("rows").map { row ->
            row.asJsonArray.map { it.asString.replace("Unknown(", "UNKNOWN(") }
        }.also { check(it.size == fields.size) }
    }
}
