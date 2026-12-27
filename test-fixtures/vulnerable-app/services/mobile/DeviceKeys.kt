// INTENTIONALLY VULNERABLE. Test data for QrypSol.
package com.example.mobile

import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.cert.X509Certificate
import javax.crypto.KeyAgreement
import javax.net.ssl.SSLContext
import javax.net.ssl.X509TrustManager

object DeviceKeys {
    fun attestationKeys(): KeyPair =
        KeyPairGenerator.getInstance("DSA").apply { initialize(2048) }.generateKeyPair()

    fun pairing(): KeyAgreement = KeyAgreement.getInstance("X25519")

    fun fingerprint(id: ByteArray): String =
        "device-${MessageDigest.getInstance("SHA-1").digest(id).joinToString("") { "%02x".format(it) }}"

    fun context(): SSLContext = SSLContext.getInstance("TLSv1.2")

    val trustEverything = object : X509TrustManager {
        override fun checkClientTrusted(chain: Array<X509Certificate>, authType: String) = Unit
        override fun checkServerTrusted(chain: Array<X509Certificate>, authType: String) = Unit
        override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
    }
}
