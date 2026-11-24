package dev.kitepon.loginbilling.dotnet

import org.junit.Assert.assertEquals
import org.junit.Test

/** The JSON the C# `LocalConfig` serializes (camelCase) reaches the core config; 1.43 freeAccounts. */
class LocalConfigTest {
    @Test fun freeAccountsAreReadAsGiven() {
        val c = parseLocalConfig("""{"audiences":["a"],"apple":null,"play":null,"googleDays":31,"freeAccounts":["ab12","CD34"]}""")
        assertEquals(listOf("ab12", "CD34"), c.freeAccounts)
    }

    @Test fun aMissingOrNullListIsEmpty() {
        assertEquals(emptyList<String>(), parseLocalConfig("""{"audiences":["a"]}""").freeAccounts)
        assertEquals(emptyList<String>(), parseLocalConfig("""{"audiences":["a"],"freeAccounts":null}""").freeAccounts)
    }
}
