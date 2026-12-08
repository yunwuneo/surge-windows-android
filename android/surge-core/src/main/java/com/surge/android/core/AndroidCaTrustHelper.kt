package com.surge.android.core

import android.content.ClipData
import android.content.ContentValues
import android.content.Context
import android.content.Intent
import android.os.Build
import android.os.Environment
import android.provider.MediaStore
import androidx.annotation.RequiresApi
import androidx.core.content.FileProvider
import java.io.File
import java.io.IOException
import java.security.KeyStore
import java.security.MessageDigest
import java.security.cert.X509Certificate
import java.util.Base64
import java.util.Locale

object AndroidCaTrustHelper {
    private const val CERT_NAME = "Surge-Root-CA.crt"

    internal fun systemCertificates(): List<X509Certificate> {
        val store = KeyStore.getInstance("AndroidCAStore").apply { load(null, null) }
        return store.aliases().toList().mapNotNull { store.getCertificate(it) as? X509Certificate }
    }

    internal fun X509Certificate.toPem(): String {
        val base64 = Base64.getMimeEncoder(64, byteArrayOf(10))
        return "-----BEGIN CERTIFICATE-----\n${base64.encodeToString(encoded)}\n-----END CERTIFICATE-----\n"
    }

    fun isCaCertInstalled(sha256Fingerprint: String): Boolean = runCatching {
        val expected = normalizeCaFingerprint(sha256Fingerprint)
        val digest = MessageDigest.getInstance("SHA-256")
        systemCertificates().any { certificate ->
            digest.digest(certificate.encoded).joinToString("") { "%02X".format(Locale.ROOT, it) } == expected
        }
    }.getOrDefault(false)

    fun exportCaToDownloads(context: Context, pemContent: String): Result<String> = runCatching {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            writeToMediaStore(context, pemContent)
        } else {
            val downloads = context.getExternalFilesDir(Environment.DIRECTORY_DOWNLOADS)
                ?: throw IOException("外部下载目录不可用")
            File(downloads, CERT_NAME).apply { writeText(pemContent) }.absolutePath
        }
    }

    @RequiresApi(Build.VERSION_CODES.Q)
    private fun writeToMediaStore(context: Context, pem: String): String {
        val resolver = context.contentResolver
        val values = ContentValues().apply {
            put(MediaStore.MediaColumns.DISPLAY_NAME, CERT_NAME)
            put(MediaStore.MediaColumns.MIME_TYPE, "application/x-x509-ca-cert")
            put(MediaStore.MediaColumns.RELATIVE_PATH, Environment.DIRECTORY_DOWNLOADS)
            put(MediaStore.MediaColumns.IS_PENDING, 1)
        }
        val uri = resolver.insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, values)
            ?: throw IOException("无法在下载目录创建证书")
        try {
            val stream = resolver.openOutputStream(uri) ?: throw IOException("无法打开证书文件")
            stream.bufferedWriter().use { it.write(pem) }
            values.clear()
            values.put(MediaStore.MediaColumns.IS_PENDING, 0)
            check(resolver.update(uri, values, null, null) == 1) { "无法发布证书文件" }
            val column = MediaStore.MediaColumns.DISPLAY_NAME
            val name = resolver.query(uri, arrayOf(column), null, null, null)?.use { cursor ->
                if (cursor.moveToFirst()) cursor.getString(cursor.getColumnIndexOrThrow(column)) else null
            } ?: throw IOException("无法读取导出的证书文件名")
            return "Download/$name"
        } catch (error: Exception) {
            runCatching { resolver.delete(uri, null, null) }
            throw error
        }
    }

    fun shareCaPem(context: Context, pemContent: String, authority: String): Result<Intent> = runCatching {
        val directory = File(context.cacheDir, "certificates").apply { mkdirs() }
        val file = File(directory, "Surge-Root-CA.pem").apply { writeText(pemContent) }
        val uri = FileProvider.getUriForFile(context, authority, file)
        Intent(Intent.ACTION_SEND).apply {
            type = "application/x-pem-file"
            putExtra(Intent.EXTRA_STREAM, uri)
            clipData = ClipData.newRawUri(file.name, uri)
            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
        }
    }
}
