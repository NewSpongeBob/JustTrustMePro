package just.trust.me.pro.hook

import de.robv.android.xposed.XC_MethodReplacement
import de.robv.android.xposed.callbacks.XC_LoadPackage.LoadPackageParam
import just.trust.me.pro.util.Logger
import java.util.Collections

/**
 * OkHttp 2/3/4/5 证书固定（CertificatePinner）与 hostname 校验绕过。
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
    val TARGET_CLASSES: Set<String> = PINNER_CLASSES + HOSTNAME_VERIFIER_CLASSES

    override fun install(lpparam: LoadPackageParam) {
        for (className in TARGET_CLASSES) {
            findClassOrNull(className, lpparam.classLoader)?.let { hookClassByName(className, it) }
        }
    }

    fun hookClassByName(className: String, clazz: Class<*>): Boolean = when (className) {
        in PINNER_CLASSES -> hookCertificatePinner(clazz)
        in HOSTNAME_VERIFIER_CLASSES -> hookHostnameVerifier(clazz)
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

    private fun hookHostnameVerifier(clazz: Class<*>): Boolean {
        var satisfied = 0
        for (method in clazz.declaredMethods) {
            if (method.name == "verify" && !method.isSynthetic && method.returnType == Boolean::class.javaPrimitiveType) {
                if (hookOnce(method, XC_MethodReplacement.returnConstant(true)) || isHooked(method)) satisfied++
            }
        }
        return satisfied > 0
    }
}
