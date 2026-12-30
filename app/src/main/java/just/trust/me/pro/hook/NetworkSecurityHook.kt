package just.trust.me.pro.hook

import de.robv.android.xposed.XC_MethodReplacement
import de.robv.android.xposed.callbacks.XC_LoadPackage.LoadPackageParam

/**
 * Android 14+ networkSecurityConfig 实现：
 * android.security.net.config.NetworkSecurityTrustManager。
 */
object NetworkSecurityHook : Hook() {
    private const val CLASS_NAME = "android.security.net.config.NetworkSecurityTrustManager"

    override fun install(lpparam: LoadPackageParam) {
        val clazz = findClassOrNull(CLASS_NAME, lpparam.classLoader) ?: return

        tryHook("NetworkSecurityTrustManager") {
            hookTrustChecks(
                clazz,
                setOf("checkServerTrusted", "checkClientTrusted"),
                "NetworkSecurityTrustManager"
            )
            clazz.declaredMethods
                .filter { it.name == "checkPins" && it.returnType == Void.TYPE }
                .forEach { method -> hookOnce(method, XC_MethodReplacement.DO_NOTHING) }
        }
    }
}
