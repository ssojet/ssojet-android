plugins {
    alias(libs.plugins.android.library)
    alias(libs.plugins.kover)
    `maven-publish`
}

group = providers.gradleProperty("GROUP").get()
version = providers.gradleProperty("VERSION_NAME").get()

android {
    namespace = "com.ssojet.android"
    compileSdk {
        version = release(37) { minorApiLevel = 2 }
    }

    defaultConfig {
        minSdk = 24
        consumerProguardFiles("consumer-rules.pro")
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
        checkDependencies = false
        // Versions are pinned on purpose and moved by Dependabot, not by lint.
        disable += setOf("GradleDependency", "NewerVersionAvailable", "AndroidGradlePluginVersion")
    }

    publishing {
        singleVariant("release") {
            withSourcesJar()
            withJavadocJar()
        }
    }
}

// The app supplies the redirect scheme; the library's own unit tests need a value.
// Set only on the unit-test component, so the published AAR keeps the placeholder.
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
    api(project(":core"))
    api(libs.kotlinx.coroutines.core)
    implementation(libs.kotlinx.coroutines.android)
    implementation(libs.androidx.browser)
    implementation(libs.androidx.core)

    testImplementation(testFixtures(project(":core")))
    testImplementation(libs.kotlinx.serialization.json)
    testImplementation(libs.junit4)
    testImplementation(kotlin("test"))
    testImplementation(libs.robolectric)
    testImplementation(libs.androidx.test.core)
    testImplementation(libs.androidx.test.junit)
    testImplementation(libs.kotlinx.coroutines.test)
}

publishing {
    publications {
        create<MavenPublication>("release") {
            artifactId = "ssojet-android"
            afterEvaluate { from(components["release"]) }
            pom {
                name.set("SSOJet Android SDK")
                description.set(
                    "Sign in with SSOJet on Android: PKCE in Custom Tabs, ID tokens verified on the device, tokens encrypted with an Android Keystore key.",
                )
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
