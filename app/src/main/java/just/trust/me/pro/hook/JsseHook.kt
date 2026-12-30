package just.trust.me.pro.hook

import de.robv.android.xposed.XC_MethodHook
import de.robv.android.xposed.callbacks.XC_LoadPackage.LoadPackageParam
import just.trust.me.pro.tls.TrustAll
import java.security.SecureRandom
import javax.net.ssl.HostnameVerifier
import javax.net.ssl.KeyManager
import javax.net.ssl.SSLContext
import javax.net.ssl.TrustManager
import javax.net.ssl.X509TrustManager

/**
 * JSSE 层 hook：SSLContext / HttpsURLConnection / TrustManagerFactory 产出的 TrustManager。
 */
object JsseHook : Hook() {
    private val TRUST_METHODS = setOf("checkServerTrusted", "checkClientTrusted")

    override fun install(lpparam: LoadPackageParam) {
        val cl = lpparam.classLoader

        tryHook("SSLContext.init") {
            val method = SSLContext::class.java.getDeclaredMethod(
                "init",
                Array<KeyManager>::class.java,
                Array<TrustManager>::class.java,
                SecureRandom::class.java
            )
            hookOnce(method, object : XC_MethodHook() {
                override fun beforeHookedMethod(param: MethodHookParam) {
                    param.args[1] = arrayOf(TrustAll.manager)
                }
            })
        }

        tryHook("HttpsURLConnection") {
            val cls = findClassOrNull("javax.net.ssl.HttpsURLConnection", cl) ?: return@tryHook
            cls.declaredMethods
                .filter {
                    (it.name == "setHostnameVerifier" || it.name == "setDefaultHostnameVerifier") &&
                        it.parameterTypes.size == 1
                }
                .forEach { method ->
                    hookOnce(method, object : XC_MethodHook() {
                        override fun beforeHookedMethod(param: MethodHookParam) {
                            param.args[0] = TrustAll.hostnameVerifier
                        }
                    })
                }
            cls.declaredMethods
                .filter {
                    (it.name == "getHostnameVerifier" || it.name == "getDefaultHostnameVerifier") &&
                        it.returnType == HostnameVerifier::class.java
                }
                .forEach { method ->
                    hookOnce(method, object : XC_MethodHook() {
                        override fun afterHookedMethod(param: MethodHookParam) {
                            param.result = TrustAll.hostnameVerifier
                        }
                    })
                }
            cls.declaredMethods
                .filter {
                    (it.name == "setSSLSocketFactory" || it.name == "setDefaultSSLSocketFactory") &&
                        it.parameterTypes.size == 1
                }
                .forEach { method ->
                    hookOnce(method, object : XC_MethodHook() {
                        override fun beforeHookedMethod(param: MethodHookParam) {
                            param.args[0] = TrustAll.socketFactory
                        }
                    })
                }
        }

        tryHook("TrustManagerFactory.getTrustManagers") {
            val tmf = Class.forName("javax.net.ssl.TrustManagerFactory", false, cl)
            tmf.declaredMethods
                .filter { it.name == "getTrustManagers" && it.parameterTypes.isEmpty() }
                .forEach { method ->
                    hookOnce(method, object : XC_MethodHook() {
                        override fun afterHookedMethod(param: MethodHookParam) {
                            (param.result as? Array<*>)?.forEach { tm ->
                                if (tm is X509TrustManager) {
                                    hookTrustChecks(tm.javaClass, TRUST_METHODS, tm.javaClass.simpleName)
                                }
                            }
                        }
                    })
                }
        }
    }
}
