package dev.kitepon.loginbilling

import org.junit.Assert.assertEquals
import org.junit.Test

class AndroidLoginBillingTest {
    @Test fun wireVersion() = assertEquals("v1", AndroidLoginBilling.wireVersion)
}
