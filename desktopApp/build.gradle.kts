import org.jetbrains.compose.desktop.application.dsl.TargetFormat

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

        nativeDistributions {
            targetFormats(TargetFormat.Deb, TargetFormat.Rpm, TargetFormat.Dmg, TargetFormat.Msi)
            packageName = "privacymesh"
            packageVersion = "0.1.0"
            description = "Sphinx onion-routed mesh VPN"
            vendor = "PrivacyMesh"
            val license = rootProject.file("LICENSE")
            if (license.exists()) {
                licenseFile.set(license)
            }

            linux {
                packageName = "privacymesh"
                debMaintainer = "privacymesh@example.com"
                appCategory = "net"
                iconFile.set(file("src/main/resources/icon.png"))
                menuGroup = "Network"
                shortcut = true
            }
            macOS {
                bundleID = "com.privacymesh.desktop"
                iconFile.set(file("src/main/resources/icon.icns"))
                appStore = false
                // Compose jpackage rejects 0.x for DMG (CFBundleVersion MAJOR must be > 0).
                packageVersion = "1.0.0"
            }
            windows {
                packageName = "PrivacyMesh"
                menuGroup = "PrivacyMesh"
                shortcut = true
                dirChooser = true
                perUserInstall = false
                iconFile.set(file("src/main/resources/icon.ico"))
                upgradeUuid = "A1B2C3D4-E5F6-7890-ABCD-EF1234567890"
            }
        }
    }
}

kotlin {
    // Host only has JDK 21 (see Wave 1 build env); 17 bytecode is still emitted by KGP defaults.
    jvmToolchain(21)
}
