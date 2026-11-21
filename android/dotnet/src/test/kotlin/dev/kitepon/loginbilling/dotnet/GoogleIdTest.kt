package dev.kitepon.loginbilling.dotnet

import android.os.Bundle
import org.junit.Assert.assertThrows
import org.junit.Test

/**
 * The members of googleid that the android part calls (GoogleSignIn.kt), on googleid 1.1.0: the version .NET Android ships
 * (no binding of 1.2.x exists). The android part itself compiles against the library's own version.
 */
class GoogleIdTest {
    private fun cls(name: String) = Class.forName("com.google.android.libraries.identity.googleid.$name")

    /** Claim came with 1.2.0: its absence shows the forced 1.1.0 is what this test runs on. */
    @Test fun runsOnGoogleid110() { assertThrows(ClassNotFoundException::class.java) { cls("Claim") } }

    @Test fun everyMemberTheAndroidPartCallsExists() {
        val builder = cls("GetGoogleIdOption\$Builder")
        builder.getConstructor()
        builder.getMethod("setServerClientId", String::class.java)
        builder.getMethod("setNonce", String::class.java)
        builder.getMethod("setFilterByAuthorizedAccounts", Boolean::class.javaPrimitiveType)
        builder.getMethod("build")
        val credential = cls("GoogleIdTokenCredential")
        credential.getField("Companion")
        credential.getField("TYPE_GOOGLE_ID_TOKEN_CREDENTIAL")
        credential.getMethod("getIdToken")
        cls("GoogleIdTokenCredential\$Companion").getMethod("createFrom", Bundle::class.java)
        cls("GoogleIdTokenParsingException")
    }
}
