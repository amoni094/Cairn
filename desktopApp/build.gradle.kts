plugins {
    alias(libs.plugins.kotlin.jvm)
    alias(libs.plugins.jetbrains.compose)
    alias(libs.plugins.kotlin.compose)
}

dependencies {
    implementation(project(":core"))
    implementation(compose.desktop.currentOs)
    implementation(compose.material)
    implementation(libs.kotlinx.coroutines.swing)
    implementation(libs.koin.core)
    implementation(libs.slf4j.simple)
}

compose.desktop {
    application {
        mainClass = "com.privacymesh.desktop.MainKt"
    }
}

kotlin {
    jvmToolchain(17)
}
