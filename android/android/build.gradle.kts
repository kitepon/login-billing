plugins {
    alias(libs.plugins.android.library)
}

android {
    namespace = "dev.kitepon.loginbilling"
    compileSdk = 36
    defaultConfig { minSdk = 26 }
    compileOptions { sourceCompatibility = JavaVersion.VERSION_17; targetCompatibility = JavaVersion.VERSION_17 }
    testOptions { unitTests.isReturnDefaultValues = true }
}

dependencies {
    api(project(":core"))
    testImplementation(libs.junit)
}
