package com.surge.android.update

import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class ApkVerificationTest {
    @Test
    fun legacyRequiresTheSameNonemptySignerSet() {
        assertTrue(hasSameApkSigners(setOf("first", "second"), setOf("second", "first")))
        assertFalse(hasSameApkSigners(setOf("first"), setOf("first", "added")))
        assertFalse(hasSameApkSigners(setOf("first", "second"), setOf("first")))
        assertFalse(hasSameApkSigners(emptySet(), emptySet()))
    }

    @Test
    fun acceptsMatchingSingleSigner() {
        val installed = ApkSigning(setOf("current"), multiple = false)
        assertTrue(hasTrustedApkSigning(installed, installed))
        assertFalse(hasTrustedApkSigning(installed, ApkSigning(emptySet(), multiple = false)))
        assertFalse(hasTrustedApkSigning(installed, ApkSigning(setOf("unrelated"), multiple = false)))
    }

    @Test
    fun modernMultipleSignersRequireExactMatchOnBothSides() {
        val installed = ApkSigning(setOf("first", "second"), multiple = true)
        val single = ApkSigning(setOf("first"), multiple = false, history = setOf("second"))
        val partialMatch = ApkSigning(setOf("first", "third"), multiple = true)
        val extraSigner = ApkSigning(setOf("first", "second", "third"), multiple = true)
        assertTrue(hasTrustedApkSigning(installed, ApkSigning(setOf("second", "first"), multiple = true)))
        assertFalse(hasTrustedApkSigning(installed, single))
        assertFalse(hasTrustedApkSigning(single, installed))
        assertFalse(hasTrustedApkSigning(installed, partialMatch))
        assertFalse(hasTrustedApkSigning(installed, extraSigner))
    }

    @Test
    fun acceptsRotationThroughArchiveHistoryAndRejectsSigningKeyRollback() {
        val old = ApkSigning(setOf("old"), multiple = false)
        val rotated = ApkSigning(setOf("new"), multiple = false, history = setOf("old", "new"))
        val unrelated = ApkSigning(setOf("other"), multiple = false, history = setOf("previous", "other"))
        assertTrue(hasTrustedApkSigning(old, rotated))
        assertFalse(hasTrustedApkSigning(rotated, old))
        assertFalse(hasTrustedApkSigning(old, unrelated))
    }

    @Test
    fun rejectsStrictDowngradesAndSupportsLongAndEqualVersionCodes() {
        val installed = (1L shl 32) + 7
        assertThrows(AppUpdateException::class.java) { requireCompatibleApkVersion(installed, installed - 1) }
        assertThrows(AppUpdateException::class.java) { requireCompatibleApkVersion(installed, 7) }
        requireCompatibleApkVersion(installed, installed)
        requireCompatibleApkVersion(installed, installed + 1)
    }
}
