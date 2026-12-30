package just.trust.me.pro.tls

import android.annotation.SuppressLint
import java.security.SecureRandom
import java.security.cert.X509Certificate
import javax.net.ssl.HostnameVerifier
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocketFactory
import javax.net.ssl.X509TrustManager

/**
 * 一律放行的 TLS 原语：TrustManager / HostnameVerifier / SSLSocketFactory。
 */
@SuppressLint("CustomX509TrustManager", "TrustAllX509TrustManager")
object TrustAll {
    val manager: X509TrustManager = object : X509TrustManager {
        override fun checkClientTrusted(chain: Array<X509Certificate>, authType: String) {
        }

        override fun checkServerTrusted(chain: Array<X509Certificate>, authType: String) {
        }

        override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()

        @Suppress("unused", "UNUSED_PARAMETER")
        fun checkServerTrusted(
            chain: Array<X509Certificate>,
            authType: String,
            host: String
        ): MutableList<X509Certificate> = chain.toMutableList()

        @Suppress("unused", "UNUSED_PARAMETER")
        fun checkClientTrusted(
            chain: Array<X509Certificate>,
            authType: String,
            host: String
        ): MutableList<X509Certificate> = chain.toMutableList()
    }

    val hostnameVerifier: HostnameVerifier = HostnameVerifier { _, _ -> true }

    val socketFactory: SSLSocketFactory by lazy {
        val context = SSLContext.getInstance("TLS")
        context.init(null, arrayOf(manager), SecureRandom())
        context.socketFactory
    }
}
