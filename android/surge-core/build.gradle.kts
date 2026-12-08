plugins {
    alias(libs.plugins.android.library)
    alias(libs.plugins.kotlin.android)
}

android {
    namespace = "com.surge.android.core"
    compileSdk = 35
    defaultConfig {
        minSdk = 26
        consumerProguardFiles("consumer-rules.pro")
    }
    // The bundled profile is the same source used by the desktop client.
    sourceSets.named("main") { assets.srcDir(rootProject.file("../profiles")) }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
}

kotlin { jvmToolchain(17) }

val libboxAar = layout.projectDirectory.file("libs/libbox.aar").asFile
val verifyLibboxAar by tasks.registering {
    doLast {
        check(libboxAar.isFile && libboxAar.length() > 0) {
            "Missing surge-core/libs/libbox.aar. Run scripts/android/Build-Libbox.ps1 from the repository root."
        }
    }
}
tasks.named("preBuild") { dependsOn(verifyLibboxAar) }

dependencies {
    // Resolve the local AAR as a module so AGP can package consumers and run lint.
    if (libboxAar.isFile) implementation("com.surge.android:libbox:local@aar")
    implementation("${libs.jna.get()}@aar")
    implementation(libs.coroutines.android)
    implementation(libs.androidx.core)
    testImplementation(libs.junit)
}
