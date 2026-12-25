package just.trust.me.pro.hook

import de.robv.android.xposed.callbacks.XC_LoadPackage.LoadPackageParam

/**
 * Android 14+ 系统 TLS / 证书信任栈 hook：
 * WebView(Chromium) 证书链验证实际经由 X509TrustManagerExtensions -> TrustManagerImpl。
 */
class ConscryptHook : BaseHook() {
    override fun initHook(lpparam: LoadPackageParam) {
        val cl = lpparam.classLoader
        for (className in listOf("com.android.org.conscrypt.TrustManagerImpl", "org.conscrypt.TrustManagerImpl")) {
            findClassOrNull(className, cl)?.let { clazz ->
                tryHook(className) {
                    hookTrustMethods(
                        clazz,
                        setOf("checkServerTrusted", "checkClientTrusted", "verifyChain", "checkTrusted"),
                        clazz.simpleName
                    )
                }
            }
        }

        findClassOrNull("android.net.http.X509TrustManagerExtensions", cl)?.let { clazz ->
            tryHook("X509TrustManagerExtensions.checkServerTrusted") {
                hookTrustMethods(clazz, setOf("checkServerTrusted"), "X509TrustManagerExtensions")
            }
        }

        findClassOrNull("com.android.org.conscrypt.Platform", cl)?.let { clazz ->
            tryHook("conscrypt.Platform.checkServerTrusted") {
                hookTrustMethods(clazz, setOf("checkServerTrusted"), "Platform")
            }
        }
    }
}
