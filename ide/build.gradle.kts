import org.jetbrains.intellij.platform.gradle.TestFrameworkType
plugins {
    kotlin("jvm") version "2.5.0"
    id("org.jetbrains.intellij.platform") version "2.20.1"
}
group = "dev.cookieinspector"
version = "0.1.0"
repositories {
    mavenCentral()
    intellijPlatform { defaultRepositories() }
}
dependencies {
    implementation("com.google.code.gson:gson:2.15.0")
    testImplementation("junit:junit:4.13.2")
    intellijPlatform {
        val localIde = providers.gradleProperty("localIde").orNull
        if (localIde == null) intellijIdea("2026.3.2") else local(localIde)
        testFramework(TestFrameworkType.Platform)
    }
}
kotlin { jvmToolchain(21) }
intellijPlatform {
    pluginConfiguration {
        ideaVersion {
            sinceBuild = "263"
            untilBuild = "263.*"
        }
    }
}
tasks.test { useJUnit() }

val windows = System.getProperty("os.name").startsWith("Windows")
val helperName = "cookie-inspector-ide" + if (windows) ".exe" else ""
val helper = file("../target/release/$helperName")
val buildBridge by tasks.registering(Exec::class) {
    workingDir("..")
    val cargo = file(System.getProperty("user.home") + "/.cargo/bin/" + if (windows) "cargo.exe" else "cargo")
    commandLine(System.getenv("CARGO") ?: cargo.takeIf { it.exists() }?.absolutePath ?: "cargo", "build", "--locked", "--release", "--bin", "cookie-inspector-ide")
    inputs.files(fileTree("../crates") { include("**/*.rs", "**/Cargo.toml") }, file("../Cargo.lock"), file("../Cargo.toml"))
    outputs.file(helper)
}
val platform = System.getProperty("os.name").substringBefore(" ").lowercase() + "-" + System.getProperty("os.arch")
tasks.processResources {
    from("../THIRD_PARTY.md") { into("META-INF") }
    dependsOn(buildBridge)
    from(helper) { into("native/$platform") }
}
tasks.buildPlugin { archiveClassifier.set(platform) }
tasks.processTestResources { from("../fixtures/contract.json") }
