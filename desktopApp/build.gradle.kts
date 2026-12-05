plugins {
    alias(libs.plugins.kotlin.jvm)
    alias(libs.plugins.jetbrains.compose)
    alias(libs.plugins.kotlin.compose)
}

dependencies {
    implementation(project(":core"))
    implementation(project(":tunnelCore"))
    implementation(compose.desktop.currentOs)
    implementation(compose.material)
    implementation(libs.kotlinx.coroutines.swing)
    implementation(libs.koin.core)
    implementation(libs.slf4j.simple)
    // core uses implementation(jna); that is not exported to consumers
    implementation(libs.jna)
}

compose.desktop {
    application {
        mainClass = "com.privacymesh.desktop.MainKt"
    }
}

kotlin {
    // Host only has JDK 21 (see Wave 1 build env); 17 bytecode is still emitted by KGP defaults.
    jvmToolchain(21)
}
