package just.trust.me.pro.hook

import de.robv.android.xposed.XC_MethodHook
import de.robv.android.xposed.XC_MethodReplacement
import de.robv.android.xposed.callbacks.XC_LoadPackage.LoadPackageParam
import just.trust.me.pro.tls.TrustAll
import just.trust.me.pro.util.Logger
import java.util.Collections
import javax.net.ssl.HostnameVerifier
import javax.net.ssl.SSLSocketFactory
import javax.net.ssl.X509TrustManager

/**
 * OkHttp 2/3/4/5 证书固定（CertificatePinner）、hostname 校验与客户端 TLS 配置绕过。
 * 支持延迟类加载触发（由 DeferredHooks 调用 hookClassByName）。
 */
object OkHttpHook : Hook() {
    private val PINNER_CLASSES = setOf(
        "okhttp3.CertificatePinner",
        "com.squareup.okhttp.CertificatePinner"
    )
    private val HOSTNAME_VERIFIER_CLASSES = setOf(
        "okhttp3.internal.tls.OkHostnameVerifier",
        "com.squareup.okhttp.internal.tls.OkHostnameVerifier"
    )
    private val CLIENT_CLASSES = setOf(
        "okhttp3.OkHttpClient\$Builder",
        "com.squareup.okhttp.OkHttpClient"
    )
    val TARGET_CLASSES: Set<String> = PINNER_CLASSES + HOSTNAME_VERIFIER_CLASSES + CLIENT_CLASSES

    override fun install(lpparam: LoadPackageParam) {
        for (className in TARGET_CLASSES) {
            findClassOrNull(className, lpparam.classLoader)?.let { hookClassByName(className, it) }
        }
    }

    fun hookClassByName(className: String, clazz: Class<*>): Boolean = when (className) {
        in PINNER_CLASSES -> hookCertificatePinner(clazz)
        in HOSTNAME_VERIFIER_CLASSES -> hookVerifyMethods(clazz) > 0
        in CLIENT_CLASSES -> hookClientConfig(clazz)
        else -> false
    }

    private fun hookCertificatePinner(clazz: Class<*>): Boolean {
        var satisfied = 0
        for (method in clazz.declaredMethods) {
            if (method.isSynthetic) continue
            val replacement = when {
                method.name == "check" && method.returnType == Void.TYPE ->
                    XC_MethodReplacement.DO_NOTHING
                method.name == "check" &&
                    (method.returnType == Boolean::class.javaPrimitiveType || method.returnType == java.lang.Boolean::class.java) ->
                    XC_MethodReplacement.returnConstant(true)
                // OkHttp 4/5 内部 check$okhttp 返回 void，直接跳过证书链比对；
                // 返回类型不匹配的重载不碰，避免拆箱 NPE
                method.name == "check\$okhttp" && method.returnType == Void.TYPE ->
                    XC_MethodReplacement.DO_NOTHING
                method.name == "findMatchingPins" && List::class.java.isAssignableFrom(method.returnType) ->
                    XC_MethodReplacement.returnConstant(Collections.emptyList<Any>())
                else -> null
            } ?: continue
            if (hookOnce(method, replacement) || isHooked(method)) satisfied++
        }
        if (satisfied > 0) Logger.info("OkHttp CertificatePinner hooked: ${clazz.name} ($satisfied methods)")
        return satisfied > 0
    }

    /**
     * 覆盖自定义 HostnameVerifier 与 sslSocketFactory 单参/双参配置，
     * 避免 App 绕过默认 OkHostnameVerifier / 系统 TrustManager。
     */
    private fun hookClientConfig(clazz: Class<*>): Boolean {
        var hooked = 0
        for (method in clazz.declaredMethods) {
            if (method.isSynthetic) continue
            val params = method.parameterTypes
            val callback = when {
                method.name == "hostnameVerifier" && params.size == 1 &&
                    HostnameVerifier::class.java.isAssignableFrom(params[0]) -> hostnameVerifierCallback()
                method.name == "sslSocketFactory" && params.size == 1 &&
                    SSLSocketFactory::class.java.isAssignableFrom(params[0]) -> socketFactoryCallback()
                method.name == "sslSocketFactory" && params.size == 2 &&
                    SSLSocketFactory::class.java.isAssignableFrom(params[0]) &&
                    X509TrustManager::class.java.isAssignableFrom(params[1]) -> sslSocketFactoryCallback()
                // OkHttp 2.x 兼容
                method.name == "setHostnameVerifier" && params.size == 1 &&
                    HostnameVerifier::class.java.isAssignableFrom(params[0]) -> hostnameVerifierCallback()
                method.name == "setSslSocketFactory" && params.size == 1 &&
                    SSLSocketFactory::class.java.isAssignableFrom(params[0]) -> socketFactoryCallback()
                else -> null
            } ?: continue
            if (hookOnce(method, callback) || isHooked(method)) hooked++
        }
        if (hooked > 0) Logger.debug("OkHttp client config hooked: ${clazz.name} ($hooked methods)")
        return hooked > 0
    }

    private fun hostnameVerifierCallback() = object : XC_MethodHook() {
        override fun beforeHookedMethod(param: MethodHookParam) {
            param.args[0] = TrustAll.hostnameVerifier
        }
    }

    private fun sslSocketFactoryCallback() = object : XC_MethodHook() {
        override fun beforeHookedMethod(param: MethodHookParam) {
            param.args[0] = TrustAll.socketFactory
            param.args[1] = TrustAll.manager
        }
    }

    private fun socketFactoryCallback() = object : XC_MethodHook() {
        override fun beforeHookedMethod(param: MethodHookParam) {
            param.args[0] = TrustAll.socketFactory
        }
    }
}
