package com.example

import android.content.Context
import androidx.test.core.app.ApplicationProvider
import com.example.core.manifest.ManifestRepository
import com.example.core.security.CryptoVerifier
import com.example.core.storage.EngineFileStore
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.io.ByteArrayOutputStream
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36])
class CryptoAndManifestVerificationTest {

    @Test
    fun `bundled signed manifest and all 16 recovery packages verify against pinned ECDSA key`() = runTest {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val verifier = CryptoVerifier()
        val store = EngineFileStore(context, verifier)
        val repo = ManifestRepository(context, store, verifier)

        val manifest = repo.loadVerifiedOfflineManifest()
        assertTrue("Manifest signature must verify", manifest.signatureValid)
        assertEquals("Expected 16 signed packages (prev + stable x 8 engines)", 16, manifest.packages.size)

        manifest.packages.forEach { pkg ->
            val bytes = store.readAssetBytes(pkg.assetFile)
            val result = verifier.verifyPackage(bytes, pkg.sha256, pkg.signature, pkg.abi)
            assertTrue("Package ${pkg.id}@${pkg.version} failed: ${result.reason}", result.allPassed)
        }
    }

    @Test
    fun `tampered package byte is rejected by SHA-256 and ECDSA`() = runTest {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val verifier = CryptoVerifier()
        val store = EngineFileStore(context, verifier)
        val repo = ManifestRepository(context, store, verifier)

        val manifest = repo.loadVerifiedOfflineManifest()
        val pkg = manifest.latestPackageFor("yt_dlp")!!
        val tampered = store.readAssetBytes(pkg.assetFile).clone()
        tampered[tampered.lastIndex] = (tampered[tampered.lastIndex].toInt() xor 0xFF).toByte()

        val result = verifier.verifyPackage(tampered, pkg.sha256, pkg.signature, pkg.abi)
        assertFalse(result.sha256Ok)
        assertFalse(result.signatureOk)
        assertFalse(result.allPassed)
    }

    @Test
    fun `DCL executable extension inside zip is blocked`() {
        val verifier = CryptoVerifier()
        val baos = ByteArrayOutputStream()
        ZipOutputStream(baos).use { zos ->
            zos.putNextEntry(ZipEntry("classes.dex"))
            zos.write(byteArrayOf(1, 2, 3, 4))
            zos.closeEntry()
        }
        val (safe, reason) = verifier.isPayloadZipSafe(baos.toByteArray())
        assertFalse(safe)
        assertTrue(reason.contains(".dex"))
    }

    @Test
    fun `semver constraints evaluate accurately`() {
        val verifier = CryptoVerifier()
        assertTrue(verifier.satisfiesConstraint("3.11.9", ">=3.11.8"))
        assertFalse(verifier.satisfiesConstraint("3.11.7", ">=3.11.8"))
        assertTrue(verifier.compareVersions("2025.02.19", "2025.04.18") < 0)
    }
}
