package just.trust.me.pro.hook

import de.robv.android.xposed.callbacks.XC_LoadPackage.LoadPackageParam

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
        "checkTrusted"
    )

    override fun install(lpparam: LoadPackageParam) {
        val cl = lpparam.classLoader
        for (className in TRUST_MANAGER_CLASSES) {
            findClassOrNull(className, cl)?.let { clazz ->
                tryHook(className) {
                    hookTrustChecks(clazz, TRUST_MANAGER_METHODS, clazz.simpleName)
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
    }
}
