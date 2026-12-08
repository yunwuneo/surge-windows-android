package com.surge.android.update

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.net.URI

class UpdateProtocolTest {
    @Test
    fun checkUrlIncludesFaynoSyncManualUpdateParameters() {
        val url = buildCheckUrl(URI("https://updates.neo7.cn"), "surge", "admin", "0.1.0+test", "beta")

        assertEquals(
            "https://updates.neo7.cn/checkVersion?app_name=surge&owner=admin&version=0.1.0%2Btest" +
                "&channel=beta&platform=android&arch=universal&updater=manual",
            url.toString(),
        )
    }

    @Test
    fun availableUpdateUsesVersionFromSignedApkFilename() {
        val url = "https://updates.neo7.cn/artifacts/surge-admin/beta/android/universal/surge-0.2.0.apk?exp=1&sig=2"
        val result = parseUpdateResponse(
            """{"changelog":"## v0.2.0\n更新内容","critical":true,"update_available":true,"update_url_apk":"$url"}""",
            "0.1.0", "beta",
        )

        assertTrue(result.updateAvailable)
        assertTrue(result.critical)
        assertEquals("0.1.0", result.currentVersion)
        assertEquals("0.2.0", result.latestVersion)
        assertEquals("beta", result.channel)
        assertEquals("## v0.2.0\n更新内容", result.changelog)
        assertEquals(url, result.downloadUrl)
        assertNull(result.expectedSha256)
        assertNull(result.expectedMd5)
    }

    @Test
    fun unavailableUpdateIgnoresDownloadLinkForAvailability() {
        val result = parseUpdateResponse(
            """{
                "critical":false, "possible_rollback":false, "update_available":false,
                "update_url_apk":"https://updates.neo7.cn/surge-0.1.0.apk"
            }""",
            "0.1.0", "beta",
        )

        assertFalse(result.updateAvailable)
        assertFalse(result.critical)
        assertEquals("0.1.0", result.latestVersion)
        assertNull(result.downloadUrl)
        assertNull(result.changelog)
        assertNull(parseUpdateResponse("""{"update_available":false}""", "0.1.0", "beta").latestVersion)
    }

    @Test
    fun parsesExplicitVersionAndTopLevelHashes() {
        val sha = "a".repeat(64)
        val md5 = "b".repeat(32)
        val url = "https://updates.neo7.cn/download?id=1"
        val result = parseUpdateResponse(
            """{"update_available":true,"version":" 0.3.0 ","update_url_apk":" ","update_url":" $url ","sha256":"$sha","md5":"$md5"}""",
            "0.1.0", "beta",
        )

        assertEquals("0.3.0", result.latestVersion)
        assertEquals(url, result.downloadUrl)
        assertEquals(sha, result.expectedSha256)
        assertEquals(md5, result.expectedMd5)
    }

    @Test
    fun parsesFallbackUrlNestedHashesAndReleaseFilename() {
        val sha = "1".repeat(64)
        val md5 = "2".repeat(32)
        val url = "https://updates.neo7.cn/surge-0.3.0-beta.1-android-universal.apk?exp=1"
        val result = parseUpdateResponse(
            """{"update_available":true,"url":"$url","hashes":{"sha256":"$sha","md5":"$md5"}}""",
            "0.1.0", "beta",
        )

        assertEquals("0.3.0-beta.1", result.latestVersion)
        assertEquals(url, result.downloadUrl)
        assertEquals(sha, result.expectedSha256)
        assertEquals(md5, result.expectedMd5)
    }

    @Test
    fun blanksFallBackToNestedHashesAndCaseDoesNotCauseAConflict() {
        val sha = "a1".repeat(32)
        val md5 = "b2".repeat(16)
        val result = parseUpdateResponse(
            """{"update_available":true,"url":"https://updates.neo7.cn/apk","sha256":" ","md5":"",
                "hashes":{"sha256":" $sha ","md5":"$md5"}}""",
            "0.1.0", "beta",
        )
        assertEquals(sha, result.expectedSha256)
        assertEquals(md5, result.expectedMd5)

        val matching = parseUpdateResponse(
            """{"update_available":false,"sha256":"${sha.uppercase()}","md5":"$md5",
                "hashes":{"sha256":"$sha","md5":" "}}""",
            "0.1.0", "beta",
        )
        assertEquals(sha, matching.expectedSha256)
        assertEquals(md5, matching.expectedMd5)
    }

    @Test
    fun rejectsMalformedAndConflictingHashesFromEitherLocation() {
        val malformedOrConflicting = listOf(
            """"sha256":"abcd"""",
            """"md5":15""",
            """"hashes":{"md5":"${"z".repeat(32)}"}""",
            """"sha256":"${"1".repeat(64)}","hashes":{"sha256":"${"2".repeat(64)}"}""",
            """"md5":"${"1".repeat(32)}","hashes":{"md5":"${"2".repeat(32)}"}""",
        )
        for (fields in malformedOrConflicting) {
            assertThrows(AppUpdateException::class.java) {
                parseUpdateResponse("""{"update_available":false,$fields}""", "0.1.0", "beta")
            }
        }
    }

    @Test
    fun infersVersionFromASubstringAndAllowsUnknownVersion() {
        val embedded = parseUpdateResponse(
            """{"update_available":true,"url":"https://updates.neo7.cn/Surge%20Android_v1.2.3-beta.1%2Bbuild.4_signed.apk"}""",
            "0.1.0", "beta",
        )
        val unknown = parseUpdateResponse(
            """{"update_available":true,"url":"https://updates.neo7.cn/download?id=2","version":" "}""",
            "0.1.0", "beta",
        )

        assertEquals("1.2.3-beta.1+build.4", embedded.latestVersion)
        assertTrue(unknown.updateAvailable)
        assertNull(unknown.latestVersion)
        assertEquals("surge-update.apk", updateApkFilename(unknown.latestVersion))
        assertEquals("surge-1.2.3-beta.1+build.4.apk", updateApkFilename(embedded.latestVersion))
    }

    @Test
    fun requiresHttpsAndAnAllowlistedHost() {
        requireHttpsUri("https://UPDATES.NEO7.CN/download")
        requireHttpsUri("https://bucket.oss.aliyuncs.com/download")
        for (address in listOf(
            "http://updates.neo7.cn/download",
            "https://updates.neo7.cn.example/download",
            "https://evil-aliyuncs.com/download",
            "https://aliyuncs.com/download",
            "https://updates.neo7.cn@evil.test/download",
            "https://127.0.0.1/download",
            "https://[::1]/download",
        )) {
            assertThrows(address, AppUpdateException::class.java) { requireHttpsUri(address) }
        }
        requireHttpsUri("https://127.0.0.1/download") { it == "127.0.0.1" }
        assertThrows(AppUpdateException::class.java) {
            parseUpdateResponse(
                """{"update_available":true,"url":"https://evil-aliyuncs.com/download"}""", "0.1.0", "beta",
            )
        }
    }

    @Test
    fun comparesSchemeHostAndNormalizedHttpsPort() {
        val defaultPort = URI("https://updates.neo7.cn/checkVersion")
        assertTrue(defaultPort.hasSameOrigin(URI("HTTPS://UPDATES.NEO7.CN:443/apk")))
        assertFalse(defaultPort.hasSameOrigin(URI("https://updates.neo7.cn:444/apk")))
        assertFalse(defaultPort.hasSameOrigin(URI("http://updates.neo7.cn:443/apk")))
        assertFalse(defaultPort.hasSameOrigin(URI("https://bucket.oss.aliyuncs.com/apk")))
    }

    @Test
    fun parsesSinglePartETagAndContentMd5() {
        val md5 = "900150983cd24fb0d6963f7d28e17f72"

        assertEquals(md5, md5FromETag(""" "${md5.uppercase()}" """))
        assertEquals(md5, md5FromETag(md5))
        assertNull(md5FromETag(""""$md5-3""""))
        assertNull(md5FromETag("""W/"$md5""""))
        assertNull(md5FromETag("anything-else"))
        assertEquals(md5, md5FromContentHeader("kAFQmDzST7DWlj99KOF/cg=="))
        assertEquals(md5, md5FromContentHeader(md5.uppercase()))
        assertThrows(AppUpdateException::class.java) { md5FromContentHeader("YWJj") }
    }
}
