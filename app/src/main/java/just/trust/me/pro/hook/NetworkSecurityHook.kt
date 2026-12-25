package just.trust.me.pro.hook

import de.robv.android.xposed.XC_MethodReplacement
import de.robv.android.xposed.callbacks.XC_LoadPackage.LoadPackageParam

/**
 * android.security.net.config.NetworkSecurityTrustManager（Android 14+ 的 networkSecurityConfig 实现）。
 */
class NetworkSecurityHook : BaseHook() {
    override fun initHook(lpparam: LoadPackageParam) {
        val clazz = findClassOrNull("android.security.net.config.NetworkSecurityTrustManager", lpparam.classLoader)
            ?: return

        tryHook("NetworkSecurityTrustManager") {
            hookTrustMethods(
                clazz,
                setOf("checkServerTrusted", "checkClientTrusted"),
                "NetworkSecurityTrustManager"
            )
            clazz.declaredMethods
                .filter { it.name == "checkPins" && it.returnType == Void.TYPE }
                .forEach { method ->
                    hookOnce(method, XC_MethodReplacement.DO_NOTHING)
                }
        }
    }
}
