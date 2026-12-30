package just.trust.me.pro.hook

import de.robv.android.xposed.XC_MethodHook
import de.robv.android.xposed.XC_MethodReplacement
import de.robv.android.xposed.callbacks.XC_LoadPackage.LoadPackageParam
import just.trust.me.pro.tls.TrustAll
import javax.net.ssl.HostnameVerifier
import javax.net.ssl.SSLSocketFactory

/**
 * 常见第三方网络库的 hostname / SSL 校验兜底 hook（支持延迟类加载触发）。
 */
object ThirdPartyHook : Hook() {
    private const val XUTILS_REQUEST_PARAMS = "org.xutils.http.RequestParams"
    private const val HTTPCLIENT_ANDROIDLIB_VERIFIER =
        "ch.boye.httpclientandroidlib.conn.ssl.AbstractVerifier"

    val TARGET_CLASSES: Set<String> = setOf(XUTILS_REQUEST_PARAMS, HTTPCLIENT_ANDROIDLIB_VERIFIER)

    override fun install(lpparam: LoadPackageParam) {
        for (name in TARGET_CLASSES) {
            findClassOrNull(name, lpparam.classLoader)?.let { hookClassByName(name, it) }
        }
    }

    fun hookClassByName(className: String, clazz: Class<*>): Boolean = when (className) {
        XUTILS_REQUEST_PARAMS -> hookXUtils(clazz)
        HTTPCLIENT_ANDROIDLIB_VERIFIER -> hookHttpClientAndroidLib(clazz)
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

    private fun hookHttpClientAndroidLib(clazz: Class<*>): Boolean {
        var count = 0
        for (method in clazz.declaredMethods) {
            if (method.name == "verify" && method.returnType == Void.TYPE) {
                if (hookOnce(method, XC_MethodReplacement.DO_NOTHING) || isHooked(method)) count++
            }
        }
        return count > 0
    }
}
