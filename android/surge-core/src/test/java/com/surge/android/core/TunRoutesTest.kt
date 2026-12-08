package com.surge.android.core

import org.junit.Assert.assertEquals
import org.junit.Test

class TunRoutesTest {
    @Test
    fun explicitRoutesSuppressBothDefaultsEvenForDualStackTun() {
        assertEquals(emptyList<String>(), defaultRouteAddresses(hasExplicitRoutes = true, ipv4 = true, ipv6 = true))
    }

    @Test
    fun noExplicitRoutesUseDefaultsForEnabledFamilies() {
        assertEquals(listOf("0.0.0.0", "::"), defaultRouteAddresses(false, ipv4 = true, ipv6 = true))
        assertEquals(listOf("0.0.0.0"), defaultRouteAddresses(false, ipv4 = true, ipv6 = false))
        assertEquals(listOf("::"), defaultRouteAddresses(false, ipv4 = false, ipv6 = true))
        assertEquals(emptyList<String>(), defaultRouteAddresses(false, ipv4 = false, ipv6 = false))
    }
}
