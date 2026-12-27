package com.example.core.security

import android.os.Build
import android.util.Base64
import java.io.File
import java.io.FileInputStream
import java.security.KeyFactory
import java.security.MessageDigest
import java.security.PublicKey
import java.security.Signature
import java.security.spec.X509EncodedKeySpec
import java.util.Locale
import java.util.zip.ZipInputStream

data class VerificationResult(
    val sha256Ok: Boolean,
    val signatureOk: Boolean,
    val abiOk: Boolean,
    val payloadSafe: Boolean,
    val computedSha256: String,
    val reason: String,
) {
    val allPassed: Boolean get() = sha256Ok && signatureOk && abiOk && payloadSafe
}

class CryptoVerifier {

    private val pinnedPublicKey: PublicKey by lazy {
        val der = Base64.decode(TrustedKeyPin.PUBLIC_KEY_SPKI_BASE64, Base64.DEFAULT)
        val keySpec = X509EncodedKeySpec(der)
        KeyFactory.getInstance("EC").generatePublic(keySpec)
    }

    fun sha256Hex(bytes: ByteArray): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(bytes)
        return digest.joinToString("") { "%02x".format(it) }
    }

    fun sha256Hex(file: File): String {
        val md = MessageDigest.getInstance("SHA-256")
        FileInputStream(file).use { input ->
            val buf = ByteArray(8192)
            while (true) {
                val read = input.read(buf)
                if (read <= 0) break
                md.update(buf, 0, read)
            }
        }
        return md.digest().joinToString("") { "%02x".format(it) }
    }

    fun verifyEcdsaSignature(data: ByteArray, signatureBase64: String): Boolean {
        return try {
            val sigBytes = Base64.decode(signatureBase64.trim(), Base64.DEFAULT)
            val sig = Signature.getInstance(TrustedKeyPin.ALGORITHM)
            sig.initVerify(pinnedPublicKey)
            sig.update(data)
            sig.verify(sigBytes)
        } catch (_: Exception) {
            false
        }
    }

    fun isAbiCompatible(packageAbi: String): Boolean {
        if (packageAbi.equals("universal", ignoreCase = true) ||
            packageAbi.equals("noarch", ignoreCase = true)
        ) {
            return true
        }
        return Build.SUPPORTED_ABIS.any { it.equals(packageAbi, ignoreCase = true) }
    }

    fun isPayloadZipSafe(zipBytes: ByteArray): Pair<Boolean, String> {
        return try {
            var entryCount = 0
            ZipInputStream(zipBytes.inputStream()).use { zis ->
                while (true) {
                    val entry = zis.nextEntry ?: break
                    val name = entry.name
                    if (name.contains("..") || name.startsWith("/") || name.startsWith("\\")) {
                        return false to "Rejected unsafe path traversal entry: $name"
                    }
                    val lower = name.lowercase(Locale.ROOT)
                    val blocked = TrustedKeyPin.BLOCKED_EXECUTABLE_EXTENSIONS.firstOrNull { lower.endsWith(it) }
                    if (blocked != null) {
                        return false to "Blocked dynamic executable ($blocked) under Play Policy: $name"
                    }
                    entryCount++
                    zis.closeEntry()
                }
            }
            if (entryCount == 0) {
                false to "Package archive is empty"
            } else {
                true to "Inspected $entryCount declarative package entries safely"
            }
        } catch (e: Exception) {
            false to "Corrupted ZIP structure: ${e.message ?: "unknown error"}"
        }
    }

    fun verifyPackage(
        zipBytes: ByteArray,
        expectedSha256: String,
        signatureBase64: String,
        packageAbi: String,
    ): VerificationResult {
        val computed = sha256Hex(zipBytes)
        val shaOk = computed.equals(expectedSha256, ignoreCase = true)
        val sigOk = verifyEcdsaSignature(zipBytes, signatureBase64)
        val abiOk = isAbiCompatible(packageAbi)
        val (safe, safeReason) = isPayloadZipSafe(zipBytes)

        val reason = when {
            !shaOk -> "SHA-256 mismatch (expected ${expectedSha256.take(12)}…, got ${computed.take(12)}…)"
            !sigOk -> "ECDSA P-256 signature verification failed against pinned key ${TrustedKeyPin.KEY_ID}"
            !abiOk -> "Package ABI '$packageAbi' incompatible with device ABIs (${Build.SUPPORTED_ABIS.joinToString()})"
            !safe -> safeReason
            else -> "Verified SHA-256, ECDSA P-256 signature, ABI ($packageAbi), and DCL safety"
        }
        return VerificationResult(shaOk, sigOk, abiOk, safe, computed, reason)
    }

    fun compareVersions(a: String, b: String): Int {
        val pa = a.split(".", "-", "_").map { it.filter(Char::isDigit).toIntOrNull() ?: 0 }
        val pb = b.split(".", "-", "_").map { it.filter(Char::isDigit).toIntOrNull() ?: 0 }
        val maxLen = maxOf(pa.size, pb.size)
        for (i in 0 until maxLen) {
            val va = pa.getOrElse(i) { 0 }
            val vb = pb.getOrElse(i) { 0 }
            if (va != vb) return va.compareTo(vb)
        }
        return 0
    }

    fun satisfiesConstraint(version: String, constraint: String): Boolean {
        val trimmed = constraint.trim()
        return when {
            trimmed.startsWith(">=") -> compareVersions(version, trimmed.removePrefix(">=").trim()) >= 0
            trimmed.startsWith(">") -> compareVersions(version, trimmed.removePrefix(">").trim()) > 0
            trimmed.startsWith("<=") -> compareVersions(version, trimmed.removePrefix("<=").trim()) <= 0
            trimmed.startsWith("<") -> compareVersions(version, trimmed.removePrefix("<").trim()) < 0
            trimmed.startsWith("==") -> compareVersions(version, trimmed.removePrefix("==").trim()) == 0
            else -> compareVersions(version, trimmed) == 0
        }
    }
}
