package dev.kitepon.loginbilling.dotnet

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Test

/** The JSON the C# `LocalConfig` serializes (camelCase) reaches the core config; 1.43 freeAccounts, 1.46 appleWeb. */
class LocalConfigTest {
    @Test fun freeAccountsAreReadAsGiven() {
        val c = parseLocalConfig("""{"audiences":["a"],"apple":null,"play":null,"googleDays":31,"freeAccounts":["ab12","CD34"]}""")
        assertEquals(listOf("ab12", "CD34"), c.freeAccounts)
    }

    @Test fun aMissingOrNullListIsEmpty() {
        assertEquals(emptyList<String>(), parseLocalConfig("""{"audiences":["a"]}""").freeAccounts)
        assertEquals(emptyList<String>(), parseLocalConfig("""{"audiences":["a"],"freeAccounts":null}""").freeAccounts)
    }

    // 1.46: the C# `LocalAppleWeb(ServicesId, ReturnUrl)` serialized camelCase reaches the core AppleWeb.
    @Test fun appleWebIsReadAsGiven() {
        val c = parseLocalConfig("""{"audiences":["a","web.id"],"appleWeb":{"servicesId":"web.id","returnUrl":"https://r.example/apple"}}""")
        assertEquals("web.id", c.appleWeb!!.servicesId)
        assertEquals("https://r.example/apple", c.appleWeb!!.returnUrl)
        assertNull(parseLocalConfig("""{"audiences":["a"]}""").appleWeb)
        assertNull(parseLocalConfig("""{"audiences":["a"],"appleWeb":null}""").appleWeb)
    }

    @Test fun anAppleWebThatBreaksTheRuleIsRefusedWhenTheConfigIsRead() {
        assertThrows(IllegalArgumentException::class.java) { parseLocalConfig("""{"audiences":["a"],"appleWeb":{"servicesId":"web.id","returnUrl":"https://r.example/apple"}}""") }
        assertThrows(IllegalArgumentException::class.java) { parseLocalConfig("""{"audiences":["web.id"],"appleWeb":{"servicesId":"web.id","returnUrl":"http://r.example/apple"}}""") }
    }
}
