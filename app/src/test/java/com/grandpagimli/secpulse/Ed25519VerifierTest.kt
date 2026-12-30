package com.grandpagimli.secpulse

import com.grandpagimli.secpulse.intel.Ed25519Verifier
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.util.Base64

class Ed25519VerifierTest {

    @Test
    fun verifiesLiveOtaDigestSignatureAndRejectsTampering() {
        val digestFile = listOf(File("../ota/intel_digest.json"), File("ota/intel_digest.json"))
            .firstOrNull { it.exists() }
        val sigFile = listOf(File("../ota/intel_digest.json.sig"), File("ota/intel_digest.json.sig"))
            .firstOrNull { it.exists() }
        assertTrue("Expected ota/intel_digest.json to exist", digestFile != null && sigFile != null)

        val digestBytes = digestFile!!.readBytes()
        val sigB64 = sigFile!!.readText().trim()

        assertTrue(
            "Valid live digest signature must verify",
            Ed25519Verifier.verifyBase64(digestBytes, sigB64),
        )

        val tampered = digestBytes.copyOf()
        tampered[0] = (tampered[0].toInt() xor 0x01).toByte()
        assertFalse(
            "Single-bit tampered digest must fail verification",
            Ed25519Verifier.verifyBase64(tampered, sigB64),
        )

        val badSig = Base64.getDecoder().decode(sigB64)
        badSig[63] = (badSig[63].toInt() xor 0x80).toByte()
        assertFalse(
            "Corrupted signature bytes must fail verification",
            Ed25519Verifier.verify(digestBytes, badSig, Base64.getDecoder().decode(Ed25519Verifier.DIGEST_PUBKEY_B64)),
        )
    }

    @Test
    fun rejectsMalformedLengths() {
        assertFalse(Ed25519Verifier.verify(ByteArray(4), ByteArray(63), ByteArray(32)))
        assertFalse(Ed25519Verifier.verify(ByteArray(4), ByteArray(64), ByteArray(31)))
        assertFalse(Ed25519Verifier.verifyBase64(ByteArray(4), "not-base64!!!"))
    }
}
