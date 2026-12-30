package just.trust.me.pro.hook

import de.robv.android.xposed.XC_MethodHook
import de.robv.android.xposed.XC_MethodReplacement
import de.robv.android.xposed.callbacks.XC_LoadPackage.LoadPackageParam
import just.trust.me.pro.util.Logger

/**
 * Cronet 的 Java Builder 层证书固定配置绕过：
 * enablePublicKeyPinningBypassForLocalTrustAnchors(true) 与跳过 addPublicKeyPins。
 * 注意：Cronet 原生校验链路不在覆盖范围内，这类 hook 仅去掉 Builder 配置的 pin。
 */
object CronetHook : Hook() {
    val TARGET_CLASSES: Set<String> = setOf(
        "org.chromium.net.CronetEngine\$Builder",
        "org.chromium.net.impl.CronetEngineBuilderImpl"
    )

    override fun install(lpparam: LoadPackageParam) {
        for (name in TARGET_CLASSES) {
            findClassOrNull(name, lpparam.classLoader)?.let { hookClassByName(name, it) }
        }
    }

    fun hookClassByName(className: String, clazz: Class<*>): Boolean =
        if (className in TARGET_CLASSES) hookBuilder(clazz) else false

    private fun hookBuilder(clazz: Class<*>): Boolean {
        var hooked = 0
        for (method in clazz.declaredMethods) {
            if (method.isSynthetic) continue
            val callback = when {
                method.name == "enablePublicKeyPinningBypassForLocalTrustAnchors" &&
                    method.parameterTypes.contentEquals(arrayOf(Boolean::class.javaPrimitiveType)) ->
                    object : XC_MethodHook() {
                        override fun beforeHookedMethod(param: MethodHookParam) {
                            param.args[0] = true
                        }
                    }
                method.name == "addPublicKeyPins" && method.returnType == Void.TYPE ->
                    XC_MethodReplacement.DO_NOTHING
                method.name == "addPublicKeyPins" && method.returnType.isAssignableFrom(clazz) ->
                    object : XC_MethodReplacement() {
                        override fun replaceHookedMethod(param: MethodHookParam): Any? = param.thisObject
                    }
                else -> null
            } ?: continue
            if (hookOnce(method, callback) || isHooked(method)) hooked++
        }
        if (hooked > 0) Logger.debug("Cronet builder pinning hooked: ${clazz.name} ($hooked methods)")
        return hooked > 0
    }
}
