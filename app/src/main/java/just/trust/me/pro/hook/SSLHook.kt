package just.trust.me.pro.hook

import de.robv.android.xposed.XC_MethodHook
import de.robv.android.xposed.callbacks.XC_LoadPackage.LoadPackageParam
import just.trust.me.pro.util.SSLUtils
import java.security.SecureRandom
import javax.net.ssl.HostnameVerifier
import javax.net.ssl.SSLContext
import javax.net.ssl.TrustManager

/**
 * JSSE 层（SSLContext / HttpsURLConnection）与 TrustManagerFactory 产出的 TrustManager。
 */
class SSLHook : BaseHook() {
    override fun initHook(lpparam: LoadPackageParam) {
        val cl = lpparam.classLoader
        val trustAllFactory = SSLUtils.createTrustAllSSLSocketFactory()
        val trustAllVerifier = SSLUtils.createTrustAllHostnameVerifier()

        tryHook("SSLContext.init") {
            val cls = SSLContext::class.java
            val m = cls.getDeclaredMethod(
                "init",
                Array<javax.net.ssl.KeyManager>::class.java,
                Array<TrustManager>::class.java,
                SecureRandom::class.java
            )
            hookOnce(m, object : XC_MethodHook() {
                override fun beforeHookedMethod(param: MethodHookParam) {
                    param.args[1] = arrayOf(SSLUtils.createTrustAll())
                }
            })
        }

        tryHook("HttpsURLConnection") {
            val cls = findClassOrNull("javax.net.ssl.HttpsURLConnection", cl) ?: return@tryHook
            cls.declaredMethods.filter { it.name == "setHostnameVerifier" && it.parameterTypes.size == 1 }.forEach { m ->
                hookOnce(m, object : XC_MethodHook() {
                    override fun beforeHookedMethod(param: MethodHookParam) {
                        param.args[0] = trustAllVerifier
                    }
                })
            }
            cls.declaredMethods.filter { it.name == "setDefaultHostnameVerifier" && it.parameterTypes.size == 1 }.forEach { m ->
                hookOnce(m, object : XC_MethodHook() {
                    override fun beforeHookedMethod(param: MethodHookParam) {
                        param.args[0] = trustAllVerifier
                    }
                })
            }
            cls.declaredMethods.filter { (it.name == "getHostnameVerifier" || it.name == "getDefaultHostnameVerifier") && it.returnType == HostnameVerifier::class.java }.forEach { m ->
                hookOnce(m, object : XC_MethodHook() {
                    override fun afterHookedMethod(param: MethodHookParam) {
                        param.result = trustAllVerifier
                    }
                })
            }
            cls.declaredMethods.filter { (it.name == "setSSLSocketFactory" || it.name == "setDefaultSSLSocketFactory") && it.parameterTypes.size == 1 }.forEach { m ->
                hookOnce(m, object : XC_MethodHook() {
                    override fun beforeHookedMethod(param: MethodHookParam) {
                        param.args[0] = trustAllFactory
                    }
                })
            }
        }

        tryHook("TrustManagerFactory.getTrustManagers") {
            val tmf = Class.forName("javax.net.ssl.TrustManagerFactory", false, cl)
            tmf.declaredMethods.filter { it.name == "getTrustManagers" && it.parameterTypes.isEmpty() }.forEach { m ->
                hookOnce(m, object : XC_MethodHook() {
                    override fun afterHookedMethod(param: MethodHookParam) {
                        (param.result as? Array<*>)?.forEach { tm ->
                            if (tm is javax.net.ssl.X509TrustManager) {
                                hookTrustMethods(tm.javaClass, setOf("checkServerTrusted", "checkClientTrusted"), tm.javaClass.simpleName)
                            }
                        }
                    }
                })
            }
        }
    }
}
