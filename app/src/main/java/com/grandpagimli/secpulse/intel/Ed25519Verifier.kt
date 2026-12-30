package com.grandpagimli.secpulse.intel

import java.math.BigInteger
import java.security.MessageDigest
import java.util.Base64

/**
 * Pure-JVM RFC 8032 Ed25519 verifier (Section 5.1.7).
 * Safe on minSdk 29+, R8/ProGuard-friendly, zero external dependencies.
 */
object Ed25519Verifier {

    const val DIGEST_PUBKEY_B64 = "v1O5zDQPzcPErCTxw/idze63pnMYgDaud0v/JvJhSJw="

    private val P: BigInteger = BigInteger.ONE.shiftLeft(255).subtract(BigInteger.valueOf(19))
    private val L: BigInteger = BigInteger(
        "1000000000000000000000000000000014def9dea2f79cd65812631a5cf5d3ed",
        16,
    )
    private val TWO: BigInteger = BigInteger.valueOf(2)
    private val D: BigInteger = BigInteger.valueOf(-121665)
        .multiply(BigInteger.valueOf(121666).modInverse(P))
        .mod(P)
    private val D2: BigInteger = D.multiply(TWO).mod(P)
    private val SQRT_M1: BigInteger = TWO.modPow(
        P.subtract(BigInteger.ONE).divide(BigInteger.valueOf(4)),
        P,
    )
    private val EXP_P3_8: BigInteger = P.add(BigInteger.valueOf(3)).divide(BigInteger.valueOf(8))

    private data class Point(val x: BigInteger, val y: BigInteger, val z: BigInteger, val t: BigInteger)

    private val IDENTITY = Point(BigInteger.ZERO, BigInteger.ONE, BigInteger.ONE, BigInteger.ZERO)

    private val BASE_POINT: Point by lazy {
        val by = BigInteger.valueOf(4).multiply(BigInteger.valueOf(5).modInverse(P)).mod(P)
        val bx = recoverX(by, 0) ?: error("Invalid Ed25519 base point")
        Point(bx, by, BigInteger.ONE, bx.multiply(by).mod(P))
    }

    fun verifyBase64(
        message: ByteArray,
        signatureB64: String,
        publicKeyB64: String = DIGEST_PUBKEY_B64,
    ): Boolean = runCatching {
        val sig = Base64.getDecoder().decode(signatureB64.trim())
        val pub = Base64.getDecoder().decode(publicKeyB64.trim())
        verify(message, sig, pub)
    }.getOrDefault(false)

    fun verify(message: ByteArray, signature: ByteArray, publicKey: ByteArray): Boolean {
        if (signature.size != 64 || publicKey.size != 32) return false

        val rBytes = signature.copyOfRange(0, 32)
        val sBytes = signature.copyOfRange(32, 64)

        val s = leBytesToBigInt(sBytes)
        if (s >= L) return false

        val aPoint = decodePoint(publicKey) ?: return false
        val rPoint = decodePoint(rBytes) ?: return false

        val h = sha512(rBytes, publicKey, message)
        val k = leBytesToBigInt(h).mod(L)

        val lhs = scalarMul(BASE_POINT, s)
        val rhs = add(rPoint, scalarMul(aPoint, k))
        return pointsEqual(lhs, rhs)
    }

    private fun decodePoint(encoded: ByteArray): Point? {
        if (encoded.size != 32) return null
        val sign = (encoded[31].toInt() ushr 7) and 1
        val copy = encoded.copyOf()
        copy[31] = (copy[31].toInt() and 0x7f).toByte()
        val y = leBytesToBigInt(copy)
        if (y >= P) return null
        val x = recoverX(y, sign) ?: return null
        return Point(x, y, BigInteger.ONE, x.multiply(y).mod(P))
    }

    private fun recoverX(y: BigInteger, sign: Int): BigInteger? {
        val y2 = y.multiply(y).mod(P)
        val num = y2.subtract(BigInteger.ONE).mod(P)
        val den = D.multiply(y2).add(BigInteger.ONE).mod(P)
        val x2 = num.multiply(den.modInverse(P)).mod(P)

        if (x2.signum() == 0) {
            return if (sign == 1) null else BigInteger.ZERO
        }

        var x = x2.modPow(EXP_P3_8, P)
        if (x.multiply(x).subtract(x2).mod(P).signum() != 0) {
            x = x.multiply(SQRT_M1).mod(P)
        }
        if (x.multiply(x).subtract(x2).mod(P).signum() != 0) {
            return null
        }
        if (x.testBit(0) != (sign == 1)) {
            x = P.subtract(x)
        }
        return x
    }

    private fun add(p1: Point, p2: Point): Point {
        val a = p1.y.subtract(p1.x).multiply(p2.y.subtract(p2.x)).mod(P)
        val b = p1.y.add(p1.x).multiply(p2.y.add(p2.x)).mod(P)
        val c = p1.t.multiply(D2).multiply(p2.t).mod(P)
        val d = p1.z.multiply(TWO).multiply(p2.z).mod(P)
        val e = b.subtract(a).mod(P)
        val f = d.subtract(c).mod(P)
        val g = d.add(c).mod(P)
        val h = b.add(a).mod(P)
        return Point(
            x = e.multiply(f).mod(P),
            y = g.multiply(h).mod(P),
            z = f.multiply(g).mod(P),
            t = e.multiply(h).mod(P),
        )
    }

    private fun scalarMul(point: Point, scalar: BigInteger): Point {
        var result = IDENTITY
        var addend = point
        var k = scalar
        while (k.signum() > 0) {
            if (k.testBit(0)) result = add(result, addend)
            addend = add(addend, addend)
            k = k.shiftRight(1)
        }
        return result
    }

    private fun pointsEqual(p1: Point, p2: Point): Boolean {
        val xMatch = p1.x.multiply(p2.z).mod(P) == p2.x.multiply(p1.z).mod(P)
        val yMatch = p1.y.multiply(p2.z).mod(P) == p2.y.multiply(p1.z).mod(P)
        return xMatch && yMatch
    }

    private fun leBytesToBigInt(bytes: ByteArray): BigInteger = BigInteger(1, bytes.reversedArray())

    private fun sha512(a: ByteArray, b: ByteArray, c: ByteArray): ByteArray =
        MessageDigest.getInstance("SHA-512").run {
            update(a)
            update(b)
            update(c)
            digest()
        }
}
