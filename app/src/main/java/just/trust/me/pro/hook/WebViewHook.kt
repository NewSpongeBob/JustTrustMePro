package just.trust.me.pro.hook

import de.robv.android.xposed.XC_MethodHook
import de.robv.android.xposed.callbacks.XC_LoadPackage.LoadPackageParam
import just.trust.me.pro.util.LogUtils

/**
 * WebView SSL 错误处理 hook（Android 14+ 系统 WebView 与腾讯 X5），并默认开启 WebView 远程调试。
 *
 * 通过 hook WebViewClient 构造函数捕获真实子类（包括类名已混淆的自定义 WebViewClient），
 * 自动覆盖其 onReceivedSslError 重写方法，避免全量 dex 类扫描带来的启动卡顿。
 */
class WebViewHook : BaseHook() {
    override fun initHook(lpparam: LoadPackageParam) {
        val cl = lpparam.classLoader
        findClassOrNull("android.webkit.WebView", cl)?.let { enableWebViewDebug(it) }
        hookClientBase(findClassOrNull("android.webkit.WebViewClient", cl), "android.webkit.WebView", cl)
        hookClientBase(findClassOrNull(X5_CLIENT_CLASS, cl), X5_WEBVIEW_CLASS, cl)
    }

    /** 供 Main 的延迟加载重试在 X5 类晚加载时调用。 */
    fun hookX5ClientClass(clientBaseClass: Class<*>): Boolean {
        val cl = clientBaseClass.classLoader ?: return false
        enableWebViewDebugIfNeeded(cl)
        return hookClientBase(clientBaseClass, X5_WEBVIEW_CLASS, cl)
    }

    private fun enableWebViewDebugIfNeeded(cl: ClassLoader) {
        if (!ENABLE_WEBVIEW_DEBUG) return
        findClassOrNull("android.webkit.WebView", cl)?.let { enableWebViewDebug(it) }
    }

    /**
     * 默认开启 WebView 调试（chrome://inspect 可见 webview_devtools_remote_<pid>，即使 App 非 debuggable）。
     * Chromium 在首次创建 WebView 初始化 provider 时可能重置调试开关，因此：
     * 1) hook setter 强制入参恒为 true；2) 在每个 WebView 实例构造完成后重新断言一次。
     */
    private fun enableWebViewDebug(webViewClass: Class<*>) {
        if (!ENABLE_WEBVIEW_DEBUG) return
        tryHook("WebView.setWebContentsDebuggingEnabled") {
            webViewClass.getMethod("setWebContentsDebuggingEnabled", Boolean::class.javaPrimitiveType)
                .invoke(null, true)
            for (m in webViewClass.declaredMethods) {
                if (m.name == "setWebContentsDebuggingEnabled" && m.parameterTypes.size == 1) {
                    hookOnce(m, object : XC_MethodHook() {
                        override fun beforeHookedMethod(param: MethodHookParam) {
                            param.args[0] = true
                        }
                    })
                }
            }
            for (ctor in webViewClass.declaredConstructors) {
                hookOnce(ctor, object : XC_MethodHook() {
                    override fun afterHookedMethod(param: MethodHookParam) {
                        webViewClass.getMethod("setWebContentsDebuggingEnabled", Boolean::class.javaPrimitiveType)
                            .invoke(null, true)
                    }
                })
            }
            LogUtils.info("WebView remote debugging enabled by default")
        }
    }

    private fun hookClientBase(clientBaseClass: Class<*>?, webViewClassName: String, cl: ClassLoader): Boolean {
        if (clientBaseClass == null) return false
        val baseOk = hookClientClassHierarchy(clientBaseClass)
        tryHook("$clientBaseClass constructors") {
            // 任何子类实例化（含匿名内部类、混淆名类）时，动态 hook 其重写的 onReceivedSslError
            for (ctor in clientBaseClass.declaredConstructors) {
                hookOnce(ctor, object : XC_MethodHook() {
                    override fun afterHookedMethod(param: MethodHookParam) {
                        val instance = param.thisObject ?: return
                        hookClientClassHierarchy(instance.javaClass)
                    }
                })
            }
        }

        // 兜底：setWebViewClient 调用后再确认实例所属类已 hook（after 钩子调用原方法无递归风险）
        // 注意 boot class 的 classLoader 为 null，必须使用 App 的 cl 去查 android.webkit.WebView
        var setterCount = 0
        findClassOrNull(webViewClassName, cl)?.let { webViewClass ->
            webViewClass.declaredMethods
                .filter { it.name == "setWebViewClient" && it.parameterTypes.size == 1 }
                .forEach { m ->
                    if (hookOnce(m, object : XC_MethodHook() {
                            override fun afterHookedMethod(param: MethodHookParam) {
                                param.args.firstOrNull()?.let { instance ->
                                    hookClientClassHierarchy(instance.javaClass)
                                }
                            }
                        }) || HookRegistry.isHooked(m)) setterCount++
                }
        }
        LogUtils.info("WebViewClient hook summary ($webViewClassName): baseOk=$baseOk, setWebViewClient=$setterCount")
        return baseOk
    }

    companion object {
        const val X5_CLIENT_CLASS = "com.tencent.smtt.sdk.WebViewClient"
        private const val X5_WEBVIEW_CLASS = "com.tencent.smtt.sdk.WebView"
        private const val ENABLE_WEBVIEW_DEBUG = true
    }
}
