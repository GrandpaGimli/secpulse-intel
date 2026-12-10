package com.grandpagimli.secpulse.data.remote

import com.grandpagimli.secpulse.domain.KbBundle
import com.grandpagimli.secpulse.domain.KbCodec
import kotlinx.serialization.Serializable
import okhttp3.OkHttpClient
import java.security.MessageDigest

@Serializable
data class KbManifest(val version: Int, val url: String, val sha256: String)

class KbOtaSyncClient(private val http: OkHttpClient) {

    class OtaException(message: String) : Exception(message)

    /** Returns null when the remote version is not newer than [currentVersion]. */
    suspend fun fetchIfNewer(manifestUrl: String, currentVersion: Int): KbBundle? {
        val manifest = KbCodec.json.decodeFromString(KbManifest.serializer(), http.fetchText(manifestUrl))
        if (manifest.version <= currentVersion) return null
        if (!manifest.url.startsWith("https://")) throw OtaException("Bundle URL must be https")

        val bytes = http.fetchBytes(manifest.url)
        val actual = sha256Hex(bytes)
        if (!actual.equals(manifest.sha256.trim(), ignoreCase = true)) {
            throw OtaException("SHA-256 mismatch: bundle rejected")
        }
        val bundle = KbCodec.parse(bytes.toString(Charsets.UTF_8))
        val problems = KbCodec.validate(bundle)
        if (problems.isNotEmpty()) throw OtaException("Invalid bundle: ${problems.first()}")
        return bundle.copy(version = manifest.version)
    }

    companion object {
        fun sha256Hex(bytes: ByteArray): String =
            MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }
    }
}
