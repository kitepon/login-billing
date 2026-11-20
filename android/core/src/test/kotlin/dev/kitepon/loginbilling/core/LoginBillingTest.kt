package dev.kitepon.loginbilling.core

import org.junit.Assert.assertEquals
import org.junit.Test

class LoginBillingTest {
    @Test fun wireVersion() = assertEquals("v1", LoginBilling.WIRE_VERSION)
}
