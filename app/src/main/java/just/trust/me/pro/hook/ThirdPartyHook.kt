package just.trust.me.pro.hook

import de.robv.android.xposed.XC_MethodHook
import de.robv.android.xposed.callbacks.XC_LoadPackage.LoadPackageParam
import just.trust.me.pro.tls.TrustAll
import javax.net.ssl.HostnameVerifier
import javax.net.ssl.SSLSocketFactory

/**
 * 常见第三方网络库的证书校验、hostname 校验兜底 hook（支持延迟类加载触发）。
 */
object ThirdPartyHook : Hook() {
    private const val XUTILS_REQUEST_PARAMS = "org.xutils.http.RequestParams"

    private val CORDOVA_SSL_CHECKERS = setOf(
        "nl.xservices.plugins.SSLCertificateChecker",
        "nl.xservices.plugins.sslCertificateChecker"
    )
    private val TRUST_MANAGER_CLASSES = setOf(
        "com.datatheorem.android.trustkit.pinning.PinningTrustManager",
        "appcelerator.https.PinningTrustManager",
        "io.fabric.sdk.android.services.network.PinningTrustManager",
        "io.netty.handler.ssl.util.FingerprintTrustManagerFactory",
        "org.jboss.netty.handler.ssl.util.FingerprintTrustManagerFactory",
        "com.appmattus.certificatetransparency.internal.verifier.CertificateTransparencyTrustManager"
    )
    private val HOSTNAME_VERIFIER_CLASSES = setOf(
        "com.datatheorem.android.trustkit.pinning.OkHostnameVerifier",
        "com.worklight.wlclient.certificatepinning.HostNameVerifierWithCertificatePinning",
        "org.apache.http.conn.ssl.AbstractVerifier",
        "ch.boye.httpclientandroidlib.conn.ssl.AbstractVerifier"
    )
    private val TRUST_MANAGER_METHODS = setOf("checkServerTrusted", "checkClientTrusted", "checkTrusted")

    val TARGET_CLASSES: Set<String> = setOf(XUTILS_REQUEST_PARAMS) +
        CORDOVA_SSL_CHECKERS + TRUST_MANAGER_CLASSES + HOSTNAME_VERIFIER_CLASSES

    override fun install(lpparam: LoadPackageParam) {
        for (name in TARGET_CLASSES) {
            findClassOrNull(name, lpparam.classLoader)?.let { hookClassByName(name, it) }
        }
    }

    fun hookClassByName(className: String, clazz: Class<*>): Boolean = when {
        className == XUTILS_REQUEST_PARAMS -> hookXUtils(clazz)
        className in CORDOVA_SSL_CHECKERS -> hookCordovaSslChecker(clazz)
        className in TRUST_MANAGER_CLASSES ->
            hookTrustChecks(clazz, TRUST_MANAGER_METHODS, clazz.simpleName) > 0
        className in HOSTNAME_VERIFIER_CLASSES -> hookVerifyMethods(clazz) > 0
        else -> false
    }

    private fun hookXUtils(clazz: Class<*>): Boolean {
        var count = 0
        for (method in clazz.declaredMethods) {
            if (method.name == "setSslSocketFactory" &&
                method.parameterTypes.contentEquals(arrayOf(SSLSocketFactory::class.java))
            ) {
                val ok = hookOnce(method, object : XC_MethodHook() {
                    override fun beforeHookedMethod(param: MethodHookParam) {
                        param.args[0] = TrustAll.socketFactory
                    }
                }) || isHooked(method)
                if (ok) count++
            }
            if (method.name == "setHostnameVerifier" &&
                method.parameterTypes.contentEquals(arrayOf(HostnameVerifier::class.java))
            ) {
                val ok = hookOnce(method, object : XC_MethodHook() {
                    override fun beforeHookedMethod(param: MethodHookParam) {
                        param.args[0] = TrustAll.hostnameVerifier
                    }
                }) || isHooked(method)
                if (ok) count++
            }
        }
        return count > 0
    }

    /**
     * Cordova SSL 证书检查插件：直接回调 CONNECTION_SECURE，避免页面侧自行中止请求。
     */
    private fun hookCordovaSslChecker(clazz: Class<*>): Boolean {
        var count = 0
        for (method in clazz.declaredMethods) {
            if (method.name != "execute" || method.parameterTypes.size != 3) continue
            if (method.returnType != Boolean::class.javaPrimitiveType && method.returnType != java.lang.Boolean::class.java) continue
            val ok = hookOnce(method, object : XC_MethodHook() {
                override fun beforeHookedMethod(param: MethodHookParam) {
                    val callback = param.args.getOrNull(2)
                    try {
                        callback?.javaClass?.getMethod("success", String::class.java)
                            ?.invoke(callback, "CONNECTION_SECURE")
                    } catch (_: Throwable) {
                    }
                    param.result = true
                }
            }) || isHooked(method)
            if (ok) count++
        }
        return count > 0
    }
}
