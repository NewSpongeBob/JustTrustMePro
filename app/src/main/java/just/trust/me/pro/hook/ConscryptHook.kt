package just.trust.me.pro.hook

import de.robv.android.xposed.XC_MethodHook
import de.robv.android.xposed.XC_MethodReplacement
import de.robv.android.xposed.callbacks.XC_LoadPackage.LoadPackageParam
import just.trust.me.pro.tls.TrustAll
import just.trust.me.pro.util.Logger
import java.lang.reflect.Modifier
import javax.net.ssl.HostnameVerifier

/**
 * Android 14+ 系统 Conscrypt 栈 hook：WebView(Chromium) 证书链验证经由
 * X509TrustManagerExtensions -> TrustManagerImpl。
 */
object ConscryptHook : Hook() {
    private val TRUST_MANAGER_CLASSES = listOf(
        "com.android.org.conscrypt.TrustManagerImpl",
        "org.conscrypt.TrustManagerImpl"
    )
    private val TRUST_MANAGER_METHODS = setOf(
        "checkServerTrusted",
        "checkClientTrusted",
        "verifyChain",
        "checkTrusted",
        "getTrustedChainForServer"
    )
    private val PIN_MANAGER_CLASSES = listOf(
        "com.android.org.conscrypt.CertPinManager",
        "com.android.org.conscrypt.PinManager"
    )

    override fun install(lpparam: LoadPackageParam) {
        val cl = lpparam.classLoader
        for (className in TRUST_MANAGER_CLASSES) {
            findClassOrNull(className, cl)?.let { clazz ->
                tryHook(className) {
                    hookTrustChecks(clazz, TRUST_MANAGER_METHODS, clazz.simpleName)
                    hookCheckTrustedRecursive(clazz)
                }
            }
        }

        findClassOrNull("android.net.http.X509TrustManagerExtensions", cl)?.let { clazz ->
            tryHook("X509TrustManagerExtensions.checkServerTrusted") {
                hookTrustChecks(clazz, setOf("checkServerTrusted"), "X509TrustManagerExtensions")
            }
        }

        findClassOrNull("com.android.org.conscrypt.Platform", cl)?.let { clazz ->
            tryHook("conscrypt.Platform.checkServerTrusted") {
                hookTrustChecks(clazz, setOf("checkServerTrusted"), "Platform")
            }
        }

        for (className in PIN_MANAGER_CLASSES) {
            findClassOrNull(className, cl)?.let { clazz ->
                if (clazz.isInterface) {
                    Logger.debug("skip pin manager interface: $className")
                } else {
                    tryHook(className) { hookPinManager(clazz) }
                }
            }
        }

        findClassOrNull("com.android.org.conscrypt.Conscrypt", cl)?.let { clazz ->
            tryHook("Conscrypt.wrapHostnameVerifier") { hookHostnameVerifierFactory(clazz) }
        }

        findClassOrNull("com.android.org.conscrypt.OkHostnameVerifier", cl)?.let { clazz ->
            tryHook("Conscrypt.OkHostnameVerifier") { hookVerifyMethods(clazz) }
        }
    }

    /**
     * checkTrustedRecursive 是 Android 14+ TrustManagerImpl 内部的证书链构建入口；
     * 外层 checkTrusted / checkServerTrusted 已替换，这里作为方法签名变动时的兜底。
     */
    private fun hookCheckTrustedRecursive(clazz: Class<*>) {
        for (method in clazz.declaredMethods) {
            if (method.name != "checkTrustedRecursive" || method.isSynthetic) continue
            if (!List::class.java.isAssignableFrom(method.returnType)) continue
            val replacement = object : XC_MethodReplacement() {
                override fun replaceHookedMethod(param: MethodHookParam): Any? = ArrayList<Any>()
            }
            if (hookOnce(method, replacement)) {
                Logger.debug("✓ Hook: ${clazz.simpleName}.${method.name}(${method.parameterTypes.joinToString { it.simpleName }})")
            }
        }
    }

    /**
     * Android 14/15 为 com.android.org.conscrypt.CertPinManager；其他版本/实现可能为 PinManager。
     */
    private fun hookPinManager(clazz: Class<*>) {
        for (method in clazz.declaredMethods) {
            if (method.isSynthetic) continue
            if (Modifier.isAbstract(method.modifiers) || Modifier.isNative(method.modifiers)) continue
            val replacement = when {
                (method.name == "checkChainPinning" || method.name == "checkPins") &&
                    method.returnType == Void.TYPE -> XC_MethodReplacement.DO_NOTHING
                method.name == "isChainValid" &&
                    (method.returnType == Boolean::class.javaPrimitiveType || method.returnType == java.lang.Boolean::class.java) ->
                    XC_MethodReplacement.returnConstant(true)
                else -> null
            } ?: continue
            if (hookOnce(method, replacement)) {
                Logger.debug("✓ Hook: ${clazz.simpleName}.${method.name}()")
            }
        }
    }

    /** Platform.getDefaultHostnameVerifier 经由 Conscrypt.wrapHostnameVerifier 包装默认 verifier。 */
    private fun hookHostnameVerifierFactory(clazz: Class<*>) {
        for (method in clazz.declaredMethods) {
            if (method.name != "wrapHostnameVerifier" || method.parameterTypes.size != 1) continue
            if (!HostnameVerifier::class.java.isAssignableFrom(method.parameterTypes[0])) continue
            hookOnce(method, object : XC_MethodHook() {
                override fun beforeHookedMethod(param: MethodHookParam) {
                    param.args[0] = TrustAll.hostnameVerifier
                }
            })
        }
    }
}
