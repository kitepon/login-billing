version = "0.18.4"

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
    implementation(libs.androidx.credentials)
    implementation(libs.androidx.credentials.play.services.auth)
    implementation(libs.googleid)
    implementation(libs.play.services.auth)
    api(libs.billing.ktx)
    implementation(libs.code.scanner)
    implementation(libs.androidx.browser)
    testImplementation(libs.junit)
}
