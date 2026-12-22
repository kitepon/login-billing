version = "0.31.13"

// The .NET Android facade (contract: docs/function-diagram.md "Android .NET part"): translation only, every rule stays in :android.
plugins {
    alias(libs.plugins.android.library)
}

android {
    namespace = "dev.kitepon.loginbilling.dotnet"
    compileSdk = 36
    defaultConfig { minSdk = 26 }
    compileOptions { sourceCompatibility = JavaVersion.VERSION_17; targetCompatibility = JavaVersion.VERSION_17 }
    testOptions { unitTests.isReturnDefaultValues = true }
}

dependencies {
    // The facade aar carries only its own classes; the android aar and core jar of the same release ship next to it in the .nupkg.
    implementation(project(":android"))
    implementation(libs.kotlinx.serialization.json)
    testImplementation(libs.junit)
}

// .NET Android has no googleid binding past 1.1.0, so that is what runs there; the facade's unit tests run on it too (GoogleIdTest).
configurations.matching { it.name == "debugUnitTestRuntimeClasspath" }.configureEach {
    resolutionStrategy.force("com.google.android.libraries.identity.googleid:googleid:1.1.0")
}
