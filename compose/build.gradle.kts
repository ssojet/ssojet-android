plugins {
    alias(libs.plugins.android.library)
    alias(libs.plugins.kotlin.compose)
    `maven-publish`
}

group = providers.gradleProperty("GROUP").get()
version = providers.gradleProperty("VERSION_NAME").get()

android {
    namespace = "com.ssojet.compose"
    compileSdk {
        version = release(37) { minorApiLevel = 2 }
    }

    defaultConfig {
        minSdk = 24
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_11
        targetCompatibility = JavaVersion.VERSION_11
    }

    testOptions {
        targetSdk = 37
        unitTests {
            isIncludeAndroidResources = true
        }
    }

    lint {
        targetSdk = 37
        warningsAsErrors = true
        abortOnError = true
        disable += setOf("GradleDependency", "NewerVersionAvailable", "AndroidGradlePluginVersion")
    }

    publishing {
        singleVariant("release") {
            withSourcesJar()
            withJavadocJar()
        }
    }
}

// The SDK's manifest needs the app's redirect scheme; give the unit tests one.
androidComponents {
    onVariants { variant ->
        variant.hostTests.values.forEach { it.manifestPlaceholders.put("ssojetRedirectScheme", "com.ssojet.test") }
    }
}

kotlin {
    explicitApi()
    compilerOptions {
        jvmTarget.set(org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_11)
        allWarningsAsErrors.set(true)
    }
}

tasks.withType<org.jetbrains.kotlin.gradle.tasks.KotlinCompile>().configureEach {
    if (name.contains("UnitTest")) {
        compilerOptions.optIn.add("kotlinx.coroutines.ExperimentalCoroutinesApi")
    }
}

dependencies {
    api(project(":android"))
    implementation(platform(libs.compose.bom))
    api(libs.compose.runtime)
    implementation(libs.lifecycle.runtime.compose)

    testImplementation(libs.junit4)
    testImplementation(kotlin("test"))
    testImplementation(libs.robolectric)
    testImplementation(platform(libs.compose.bom))
    testImplementation(libs.compose.ui.test.junit4)
    testImplementation(libs.compose.foundation)
    testImplementation(libs.kotlinx.coroutines.test)
    debugImplementation(libs.compose.ui.test.manifest)
}

publishing {
    publications {
        create<MavenPublication>("release") {
            artifactId = "ssojet-android-compose"
            afterEvaluate { from(components["release"]) }
            pom {
                name.set("SSOJet Android SDK (Compose)")
                description.set("Jetpack Compose helpers for the SSOJet Android SDK.")
                url.set("https://github.com/ssojet/ssojet-android")
                licenses {
                    license {
                        name.set("MIT")
                        url.set("https://opensource.org/licenses/MIT")
                    }
                }
                developers {
                    developer {
                        id.set("ssojet")
                        name.set("SSOJet")
                        organization.set("SSOJet")
                        organizationUrl.set("https://ssojet.com")
                    }
                }
                scm {
                    url.set("https://github.com/ssojet/ssojet-android")
                    connection.set("scm:git:https://github.com/ssojet/ssojet-android.git")
                    developerConnection.set("scm:git:ssh://git@github.com/ssojet/ssojet-android.git")
                }
            }
        }
    }
    repositories {
        maven {
            name = "local"
            url = uri(rootProject.layout.buildDirectory.dir("repo"))
        }
    }
}
