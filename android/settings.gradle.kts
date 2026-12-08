pluginManagement {
    repositories {
        google()
        mavenCentral()
        gradlePluginPortal()
    }
}

dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    repositories {
        google()
        mavenCentral()
        exclusiveContent {
            forRepository {
                flatDir { dirs(rootDir.resolve("surge-core/libs")) }
            }
            filter { includeModule("com.surge.android", "libbox") }
        }
    }
}

rootProject.name = "Surge Android"
include(":surge-core", ":app")
