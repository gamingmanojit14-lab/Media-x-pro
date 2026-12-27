package com.example.core.security

/**
 * App-pinned EC P-256 public signing key (SPKI DER, Base64).
 * Zero private keys are embedded in the application package.
 */
object TrustedKeyPin {
    const val KEY_ID = "3EC5E1E906B3977D"
    const val ALGORITHM = "SHA256withECDSA"
    const val CURVE = "NIST P-256 (prime256v1)"
    const val FINGERPRINT_SHA256 = "3EC5E1E906B3977D025A916A69FD83B300985D17B6678CC4F915FAA054E28FD5"
    const val PUBLIC_KEY_SPKI_BASE64 =
        "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEYZ4xRtRLWWUGqycJ5IVVc6wmlKHMWSbXdAIsoFora+aNDJ+Gu+6U5XG54t6pxpN0OTRZpI6oJr8dpu3n27iRpA=="

    const val MANIFEST_ENDPOINT_HTTPS = "https://updates.mediax.invalid/v2/manifest.json"
    const val MIN_APP_VERSION_CODE = 1

    /**
     * Strictly prohibited executable extensions inside downloadable engine packages
     * to guarantee Google Play Dynamic Code Loading (DCL) compliance.
     */
    val BLOCKED_EXECUTABLE_EXTENSIONS = setOf(
        ".dex",
        ".jar",
        ".apk",
        ".aab",
        ".so",
        ".odex",
        ".oat",
        ".vdex",
        ".class",
        ".sh",
        ".elf",
    )
}
