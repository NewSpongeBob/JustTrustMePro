package just.trust.me.pro.hook

import de.robv.android.xposed.XC_MethodReplacement
import de.robv.android.xposed.callbacks.XC_LoadPackage.LoadPackageParam
import just.trust.me.pro.util.LogUtils
import java.util.Collections

/**
 * OkHttp 2 / 3 / 4 / 5 pinning 与 hostname 校验绕过。
 * 支持延迟类加载触发（由 Main 的延迟重试调用 hookClassByName）。
 */
class OkHttpHook : BaseHook() {
    override fun initHook(lpparam: LoadPackageParam) {
        for (cls in PINNER_CLASSES) {
            findClassOrNull(cls, lpparam.classLoader)?.let { hookCertificatePinner(it) }
        }
        for (cls in HOSTNAME_VERIFIER_CLASSES) {
            findClassOrNull(cls, lpparam.classLoader)?.let { hookHostnameVerifier(it) }
        }
    }

    fun hookClassByName(className: String, clazz: Class<*>): Boolean {
        return when (className) {
            in PINNER_CLASSES -> hookCertificatePinner(clazz)
            in HOSTNAME_VERIFIER_CLASSES -> hookHostnameVerifier(clazz)
            else -> false
        }
    }

    private fun hookCertificatePinner(clazz: Class<*>): Boolean {
        var satisfied = 0
        for (method in clazz.declaredMethods) {
            if (method.isSynthetic) continue
            val replacement = when {
                method.name == "check" && method.returnType == Void.TYPE -> XC_MethodReplacement.DO_NOTHING
                method.name == "check" &&
                    (method.returnType == Boolean::class.javaPrimitiveType || method.returnType == java.lang.Boolean::class.java) ->
                    XC_MethodReplacement.returnConstant(true)
                // OkHttp 4/5 internal check 返回 void 直接跳过证书链比对（返回类型不匹配的非 void 重载不碰，避免 null 导致 NPE）
                method.name == "check\$okhttp" && method.returnType == Void.TYPE -> XC_MethodReplacement.DO_NOTHING
                method.name == "findMatchingPins" && List::class.java.isAssignableFrom(method.returnType) ->
                    XC_MethodReplacement.returnConstant(Collections.emptyList<Any>())
                else -> null
            } ?: continue
            if (hookOnce(method, replacement) || HookRegistry.isHooked(method)) satisfied++
        }
        if (satisfied > 0) LogUtils.info("OkHttp CertificatePinner hooked: ${clazz.name} ($satisfied methods)")
        return satisfied > 0
    }

    private fun hookHostnameVerifier(clazz: Class<*>): Boolean {
        var satisfied = 0
        for (method in clazz.declaredMethods) {
            if (method.name == "verify" && !method.isSynthetic && method.returnType == Boolean::class.javaPrimitiveType) {
                if (hookOnce(method, XC_MethodReplacement.returnConstant(true)) || HookRegistry.isHooked(method)) satisfied++
            }
        }
        return satisfied > 0
    }

    companion object {
        val PINNER_CLASSES = setOf(
            "okhttp3.CertificatePinner",
            "com.squareup.okhttp.CertificatePinner"
        )
        val HOSTNAME_VERIFIER_CLASSES = setOf(
            "okhttp3.internal.tls.OkHostnameVerifier",
            "com.squareup.okhttp.internal.tls.OkHostnameVerifier"
        )
    }
}
