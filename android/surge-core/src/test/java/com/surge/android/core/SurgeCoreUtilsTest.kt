package com.surge.android.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class SurgeCoreUtilsTest {
    @Test
    fun `byte formatting handles binary unit boundaries and large counters`() {
        assertEquals("0 B", formatBytes(0UL))
        assertEquals("1023 B", formatBytes(1023UL))
        assertEquals("1.0 KiB", formatBytes(1024UL))
        assertEquals("1.5 MiB", formatBytes(1572864UL))
        assertEquals("16.0 EiB", formatBytes(ULong.MAX_VALUE))
        assertEquals("1.5 KiB/s", formatRate(1536UL))
    }

    @Test
    fun `delay and duration distinguish a timeout from a zero measurement`() {
        assertEquals("超时", formatDelay(null))
        assertEquals("0 ms", formatDelay(0UL))
        assertEquals("1200 ms", formatDelay(1200UL))
        assertEquals("999 ms", formatDuration(999UL))
        assertEquals("1.0 s", formatDuration(1000UL))
        assertEquals("1.5 s", formatDuration(1500UL))
    }

    @Test
    fun `relative time switches at minute hour and day boundaries`() {
        val now = 100_000_000L
        assertEquals("0秒前", formatRelativeTime(now + 5_000, now))
        assertEquals("59秒前", formatRelativeTime(now - 59_999, now))
        assertEquals("1分钟前", formatRelativeTime(now - 60_000, now))
        assertEquals("59分钟前", formatRelativeTime(now - 3_599_999, now))
        assertEquals("1小时前", formatRelativeTime(now - 3_600_000, now))
        assertEquals("23小时前", formatRelativeTime(now - 86_399_999, now))
        assertEquals("1天前", formatRelativeTime(now - 86_400_000, now))
    }

    @Test
    fun `reject policy styling matches built in names case insensitively`() {
        assertTrue(isRejectPolicy("REJECT"))
        assertTrue(isRejectPolicy("reject-drop"))
        assertTrue(isRejectPolicy("Reject-TinyGif"))
        assertFalse(isRejectPolicy("DIRECT"))
        assertFalse(isRejectPolicy("Rejected traffic"))
        assertFalse(isRejectPolicy("My-REJECT"))
    }

    @Test
    fun `CA fingerprint normalization matches compact and colon separated digests`() {
        val canonical = "0123ABCDEF987654".repeat(4)
        val colonSeparated = canonical.lowercase().chunked(2).joinToString(":")
        assertEquals(canonical, normalizeCaFingerprint(" \t$colonSeparated\n"))
        assertEquals(canonical, normalizeCaFingerprint(canonical.lowercase()))
        assertEquals(canonical, normalizeCaFingerprint(canonical))
    }

    @Test
    fun `module defaults preserve quoted nested and escaped separators`() {
        val module = listOf(
            "\uFEFF#!arguments= endpoint:\"https://example.com:8443/a,b\", matcher:(x,(y,z)), mode:primary",
            "#!arguments= mode:backup, escaped:a\\,b, empty:",
            "#!arguments-desc= mode:\"Policy, or fallback\", ignored:Description only",
            "[Rule]",
            "DOMAIN,example.com,DIRECT",
        ).joinToString("\r\n")

        assertEquals(
            mapOf(
                "endpoint" to "https://example.com:8443/a,b",
                "matcher" to "(x,(y,z))",
                "mode" to "backup",
                "escaped" to "a\\,b",
                "empty" to "",
            ),
            parseModuleArguments(module),
        )
    }

    @Test
    fun `module defaults ignore fields without a name or value separator`() {
        val module = "#!arguments=broken, :no-name, valid:yes"
        assertEquals(mapOf("valid" to "yes"), parseModuleArguments(module))
        assertEquals(emptyMap<String, String>(), parseModuleArguments("#!arguments-desc=valid:description"))
    }

    @Test
    fun `libbox error sanitization removes PEM blocks and mismatched SSH host keys`() {
        val message = "parse private key: -----BEGIN OPENSSH PRIVATE KEY-----\nshort-body\n" +
            "-----END OPENSSH PRIVATE KEY-----\nhost key mismatch, server send ssh-ed25519 U2hvcnRLZXk="
        val sanitized = LibboxEngineBridge.sanitizeError(IllegalStateException(message))
        assertEquals(
            "IllegalStateException: parse private key: <redacted-private-key>\nhost key mismatch, server send <redacted>",
            sanitized,
        )
        val incomplete = LibboxEngineBridge.sanitizeError(
            IllegalStateException("-----BEGIN PRIVATE KEY-----\npartial-body"),
        )
        assertEquals("IllegalStateException: <redacted-private-key>", incomplete)
    }

    @Test
    fun `libbox error sanitization redacts secrets and bounds long inputs`() {
        val uuid = "2cae91b3-f85c-433b-88ee-a002b9ed6d61"
        val publicKey = "dwrjY6KiAMPxKdlF7T4AWFXXBtsxeHCXtBQYeCOdZV4"
        val error = IllegalStateException(
            "failed at https://secret.example/sub?token=abc uuid=$uuid pbk=$publicKey"
        )
        val sanitized = LibboxEngineBridge.sanitizeError(error)
        assertFalse(sanitized.contains("secret.example"))
        assertFalse(sanitized.contains(uuid))
        assertFalse(sanitized.contains(publicKey))
        assertTrue(sanitized.contains("<redacted-url>"))
        assertTrue(sanitized.contains("<redacted>"))

        val longNoise = "a".repeat(25_000)
        val bounded = LibboxEngineBridge.sanitizeError(IllegalArgumentException(longNoise))
        assertTrue(bounded.length <= 8192)
        assertTrue(bounded.endsWith("…"))
    }
}
