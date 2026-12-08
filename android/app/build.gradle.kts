import java.util.Properties
import java.util.zip.ZipFile

plugins {
    alias(libs.plugins.android.application)
    alias(libs.plugins.kotlin.android)
    alias(libs.plugins.kotlin.compose)
}

private fun String.asJavaStringLiteral() = buildString {
    append('"')
    for (character in this@asJavaStringLiteral) {
        append(when (character) {
            '"' -> "\\\""
            '\\' -> "\\\\"
            '\n' -> "\\n"
            '\r' -> "\\r"
            '\t' -> "\\t"
            else -> if (character.isISOControl()) "\\" + character.code.toString(8).padStart(3, '0') else character
        })
    }
    append('"')
}

android {
    namespace = "com.surge.android"
    compileSdk = 35
    buildToolsVersion = "35.0.0"
    val configuredNdk = providers.environmentVariable("ANDROID_NDK_HOME").orNull
    ndkVersion = if (configuredNdk == null) {
        "28.2.13676358"
    } else {
        ndkPath = configuredNdk
        Properties().apply {
            file("$configuredNdk/source.properties").inputStream().use { load(it) }
        }.getProperty("Pkg.Revision")
    }
    defaultConfig {
        applicationId = "com.surge.android"
        minSdk = 26
        targetSdk = 35
        versionCode = 2
        versionName = "0.1.1"
        val updateToken = providers.environmentVariable("TEAM_UPDATE_TOKEN").orElse("")
        buildConfigField("String", "TEAM_UPDATE_TOKEN", updateToken.get().asJavaStringLiteral())
        buildConfigField("String", "UPDATE_CHANNEL", "beta".asJavaStringLiteral())
        buildConfigField("String", "UPDATE_API_BASE", "https://updates.neo7.cn".asJavaStringLiteral())
        buildConfigField("String", "UPDATE_APP_NAME", "surge".asJavaStringLiteral())
        buildConfigField("String", "UPDATE_OWNER", "admin".asJavaStringLiteral())
        ndk { abiFilters += listOf("arm64-v8a", "x86_64") }
    }
    buildFeatures {
        compose = true
        buildConfig = true
    }
    buildTypes {
        release {
            isMinifyEnabled = true
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"))
        }
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
}

kotlin { jvmToolchain(17) }

// Both native libraries must be present for every advertised ABI.
val verifyNativeLibraries by tasks.registering {
    dependsOn(":surge-core:verifyLibboxAar")
    doLast {
        val jni = rootProject.file("surge-core/src/main/jniLibs")
        val aar = rootProject.file("surge-core/libs/libbox.aar")
        ZipFile(aar).use { zip ->
            for (abi in listOf("arm64-v8a", "x86_64")) {
                val rustLibrary = jni.resolve("$abi/libsurge_uniffi.so")
                check(rustLibrary.isFile && rustLibrary.length() > 0) {
                    "Missing ${rustLibrary.name} for $abi. Run scripts/android/Build-Android.ps1."
                }
                check((zip.getEntry("jni/$abi/libbox.so")?.size ?: 0L) > 0) {
                    "libbox.aar lacks libbox.so for $abi. Run scripts/android/Build-Libbox.ps1."
                }
            }
        }
    }
}
tasks.named("preBuild") { dependsOn(verifyNativeLibraries) }

dependencies {
    implementation(project(":surge-core"))
    implementation(libs.androidx.core)
    implementation(libs.activity.compose)
    implementation(platform(libs.compose.bom))
    implementation(libs.compose.material3)
    implementation(libs.compose.icons)
    implementation(libs.compose.foundation)
    implementation(libs.navigation.compose)
    implementation(libs.lifecycle.compose)
    implementation(libs.coroutines.android)
    testImplementation(libs.junit)
    testImplementation("org.json:json:20240303")
}
