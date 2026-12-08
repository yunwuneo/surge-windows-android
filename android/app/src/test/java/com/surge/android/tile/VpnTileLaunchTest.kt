package com.surge.android.tile

import android.content.Intent
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class VpnTileLaunchTest {
    @Test
    fun launcherCannotSubmitARequestWithoutTheCurrentToken() {
        val launch = VpnTileLaunch()
        val token = launch.issueToken(Intent.FLAG_ACTIVITY_NEW_TASK)

        assertFalse(launch.consumeToken(null, 0))
        assertFalse(launch.consumeToken("unknown", 0))
        assertTrue(launch.consumeToken(token, 0))
        assertFalse(launch.consumeToken(token, 0))
    }

    @Test
    fun historyCannotIssueOrConsumeAToken() {
        val launch = VpnTileLaunch()
        val token = launch.issueToken(0)
        val history = Intent.FLAG_ACTIVITY_LAUNCHED_FROM_HISTORY or Intent.FLAG_ACTIVITY_NEW_TASK

        assertNull(launch.issueToken(history))
        assertFalse(launch.consumeToken(token, history))
        assertTrue(launch.consumeToken(token, 0))
    }

    @Test
    fun staleTokensAreRejectedAfterANewerClickOrProcessRestart() {
        val launch = VpnTileLaunch()
        val first = launch.issueToken(0)
        val second = launch.issueToken(0)

        assertFalse(launch.consumeToken(first, 0))
        assertFalse(VpnTileLaunch().consumeToken(second, 0))
        assertTrue(launch.consumeToken(second, 0))
    }

    @Test
    fun pendingIntroWaitsForDisclaimerAcceptance() {
        val intro = PendingVpnIntro()

        assertFalse(intro.consumeIfReady(disclaimerAccepted = true, reviewWelcome = false))
        intro.request()
        assertFalse(intro.consumeIfReady(disclaimerAccepted = false, reviewWelcome = false))
        assertTrue(intro.pending)
        assertTrue(intro.consumeIfReady(disclaimerAccepted = true, reviewWelcome = false))
        assertFalse(intro.pending)
        assertFalse(intro.consumeIfReady(disclaimerAccepted = true, reviewWelcome = false))
    }

    @Test
    fun repeatedClicksDuringReviewProduceOneIntroAfterClosing() {
        val intro = PendingVpnIntro()

        intro.request()
        assertFalse(intro.consumeIfReady(disclaimerAccepted = true, reviewWelcome = true))
        intro.request()
        assertTrue(intro.consumeIfReady(disclaimerAccepted = true, reviewWelcome = false))
        assertFalse(intro.consumeIfReady(disclaimerAccepted = true, reviewWelcome = false))
    }
}
