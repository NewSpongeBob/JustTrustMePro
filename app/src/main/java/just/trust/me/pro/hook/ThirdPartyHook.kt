package just.trust.me.pro.hook

import de.robv.android.xposed.XC_MethodHook
import de.robv.android.xposed.XC_MethodReplacement
import de.robv.android.xposed.callbacks.XC_LoadPackage.LoadPackageParam
import just.trust.me.pro.util.SSLUtils
import javax.net.ssl.HostnameVerifier
import javax.net.ssl.SSLSocketFactory

/**
 * 常见第三方网络/Hostname 校验库的兜底 hook（支持延迟类加载触发）。
 */
class ThirdPartyHook : BaseHook() {
    override fun initHook(lpparam: LoadPackageParam) {
        for (name in TARGET_CLASSES) {
            findClassOrNull(name, lpparam.classLoader)?.let { hookClassByName(name, it) }
        }
    }

    fun hookClassByName(className: String, clazz: Class<*>): Boolean {
        return when (className) {
            "org.xutils.http.RequestParams" -> hookXUtils(clazz)
            "ch.boye.httpclientandroidlib.conn.ssl.AbstractVerifier" -> hookHttpClientAndroidLib(clazz)
            else -> false
        }
    }

    private fun hookXUtils(clazz: Class<*>): Boolean {
        var count = 0
        for (m in clazz.declaredMethods) {
            if (m.name == "setSslSocketFactory" && m.parameterTypes.contentEquals(arrayOf(SSLSocketFactory::class.java))) {
                val ok = hookOnce(m, object : XC_MethodHook() {
                    override fun beforeHookedMethod(param: MethodHookParam) {
                        param.args[0] = SSLUtils.createTrustAllSSLSocketFactory()
                    }
                }) || HookRegistry.isHooked(m)
                if (ok) count++
            }
            if (m.name == "setHostnameVerifier" && m.parameterTypes.contentEquals(arrayOf(HostnameVerifier::class.java))) {
                val ok = hookOnce(m, object : XC_MethodHook() {
                    override fun beforeHookedMethod(param: MethodHookParam) {
                        param.args[0] = SSLUtils.createTrustAllHostnameVerifier()
                    }
                }) || HookRegistry.isHooked(m)
                if (ok) count++
            }
        }
        return count > 0
    }

    private fun hookHttpClientAndroidLib(clazz: Class<*>): Boolean {
        var count = 0
        for (m in clazz.declaredMethods) {
            if (m.name == "verify" && m.returnType == Void.TYPE) {
                if (hookOnce(m, XC_MethodReplacement.DO_NOTHING) || HookRegistry.isHooked(m)) count++
            }
        }
        return count > 0
    }

    companion object {
        val TARGET_CLASSES = setOf(
            "org.xutils.http.RequestParams",
            "ch.boye.httpclientandroidlib.conn.ssl.AbstractVerifier"
        )
    }
}
