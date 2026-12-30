package just.trust.me.pro.hook

import de.robv.android.xposed.XC_MethodHook
import de.robv.android.xposed.XC_MethodReplacement
import de.robv.android.xposed.callbacks.XC_LoadPackage.LoadPackageParam
import just.trust.me.pro.util.Logger
import java.lang.reflect.Method
import java.lang.reflect.Modifier

/**
 * WebView SSL 错误处理 hook（Android 14+ 系统 WebView 与腾讯 X5），并默认开启 WebView 远程调试。
 *
 * 通过 hook WebViewClient 构造函数与 setWebViewClient 捕获真实子类（含类名混淆的自定义
 * WebViewClient），动态 hook 其 onReceivedSslError 重写方法，避免全量 dex 类扫描带来的启动卡顿。
 */
object WebViewHook : Hook() {
    const val X5_CLIENT_CLASS = "com.tencent.smtt.sdk.WebViewClient"
    private const val X5_WEBVIEW_CLASS = "com.tencent.smtt.sdk.WebView"
    private const val ENABLE_WEBVIEW_DEBUG = true
    private val PROCEED_METHODS = listOf("proceed", "continueLoad", "continue", "ignore")

    private val hookedClientClasses = HashSet<Class<*>>()

    override fun install(lpparam: LoadPackageParam) {
        val cl = lpparam.classLoader
        findClassOrNull("android.webkit.WebView", cl)?.let { enableWebViewDebug(it) }
        hookClientClass(findClassOrNull("android.webkit.WebViewClient", cl), "android.webkit.WebView", cl)
        hookClientClass(findClassOrNull(X5_CLIENT_CLASS, cl), X5_WEBVIEW_CLASS, cl)
        hookSslErrorHandler(cl)
    }

    /**
     * 兜底：自定义 WebViewClient 未调用 super.onReceivedSslError 而是直接 cancel() 时，
     * 将 SslErrorHandler.cancel() 重定向为 proceed()。
     */
    private fun hookSslErrorHandler(cl: ClassLoader) {
        val handlerClass = findClassOrNull("android.webkit.SslErrorHandler", cl) ?: return
        val cancel = handlerClass.declaredMethods.firstOrNull {
            it.name == "cancel" && it.parameterTypes.isEmpty() && !it.isSynthetic
        } ?: return
        tryHook("SslErrorHandler.cancel") {
            hookOnce(cancel, object : XC_MethodHook() {
                override fun beforeHookedMethod(param: MethodHookParam) {
                    proceedSslHandler(param.thisObject)
                    param.result = null
                }
            })
        }
    }

    /** 供延迟重试在 X5 类晚加载时调用。 */
    fun hookX5Client(clientBaseClass: Class<*>): Boolean {
        val cl = clientBaseClass.classLoader ?: return false
        if (ENABLE_WEBVIEW_DEBUG) {
            findClassOrNull("android.webkit.WebView", cl)?.let { enableWebViewDebug(it) }
        }
        return hookClientClass(clientBaseClass, X5_WEBVIEW_CLASS, cl)
    }

    /**
     * 默认开启 WebView 调试（chrome://inspect 可见 webview_devtools_remote_<pid>，即使 App 非 debuggable）。
     * Chromium 在首次创建 WebView 初始化 provider 时可能重置调试开关，因此：
     * 1) hook setter 强制入参恒为 true；2) 每个 WebView 实例构造完成后重新断言一次。
     */
    private fun enableWebViewDebug(webViewClass: Class<*>) {
        if (!ENABLE_WEBVIEW_DEBUG) return
        tryHook("WebView.setWebContentsDebuggingEnabled") {
            val setter = webViewClass.getMethod("setWebContentsDebuggingEnabled", Boolean::class.javaPrimitiveType)
            enableNow(setter)
            for (method in webViewClass.declaredMethods) {
                if (method.name == "setWebContentsDebuggingEnabled" && method.parameterTypes.size == 1) {
                    hookOnce(method, object : XC_MethodHook() {
                        override fun beforeHookedMethod(param: MethodHookParam) {
                            param.args[0] = true
                        }
                    })
                }
            }
            for (constructor in webViewClass.declaredConstructors) {
                hookOnce(constructor, object : XC_MethodHook() {
                    override fun afterHookedMethod(param: MethodHookParam) {
                        enableNow(setter)
                    }
                })
            }
            Logger.info("WebView remote debugging enabled by default")
        }
    }

    /** 早期调用可能在 WebView provider 就绪前失败，此时由 WebView 构造完成后的 after hook 重试。 */
    private fun enableNow(setter: Method): Boolean {
        return try {
            setter.invoke(null, true)
            true
        } catch (e: Throwable) {
            Logger.debug("WebView setWebContentsDebuggingEnabled deferred: ${e.cause ?: e}")
            false
        }
    }

    private fun hookClientClass(clientBaseClass: Class<*>?, webViewClassName: String, cl: ClassLoader): Boolean {
        if (clientBaseClass == null) return false
        val baseOk = hookClientClassHierarchy(clientBaseClass)
        tryHook("$clientBaseClass constructors") {
            // 任意子类实例化（含匿名内部类、混淆名类）时动态 hook 其重写的 onReceivedSslError
            for (constructor in clientBaseClass.declaredConstructors) {
                hookOnce(constructor, object : XC_MethodHook() {
                    override fun afterHookedMethod(param: MethodHookParam) {
                        param.thisObject?.let { hookClientClassHierarchy(it.javaClass) }
                    }
                })
            }
        }

        // 兜底：setWebViewClient 之后确认实例所属类已 hook
        // boot class 的 classLoader 为 null，必须使用 App 的 cl 查找 android.webkit.WebView
        var setterCount = 0
        findClassOrNull(webViewClassName, cl)?.let { webViewClass ->
            webViewClass.declaredMethods
                .filter { it.name == "setWebViewClient" && it.parameterTypes.size == 1 }
                .forEach { method ->
                    val callback = object : XC_MethodHook() {
                        override fun afterHookedMethod(param: MethodHookParam) {
                            param.args.firstOrNull()?.let { hookClientClassHierarchy(it.javaClass) }
                        }
                    }
                    if (hookOnce(method, callback) || isHooked(method)) setterCount++
                }
        }
        Logger.info("WebViewClient hook summary ($webViewClassName): baseOk=$baseOk, setWebViewClient=$setterCount")
        return baseOk
    }

    /**
     * 对 WebViewClient 实例所在具体类及其父类链中的 onReceivedSslError 做去重 hook，
     * 覆盖 App 自定义且类名混淆的子类。
     */
    private fun hookClientClassHierarchy(clazz: Class<*>): Boolean {
        synchronized(hookedClientClasses) {
            if (clazz in hookedClientClasses) return true
            var current: Class<*>? = clazz
            var total = 0
            while (current != null && current.name != "java.lang.Object") {
                for (method in current.declaredMethods) {
                    if (method.name != "onReceivedSslError" || method.returnType != Void.TYPE) continue
                    if (method.parameterTypes.size != 3 || method.parameterTypes[1].simpleName != "SslErrorHandler") continue
                    if (Modifier.isAbstract(method.modifiers) || method.isSynthetic) continue
                    val ok = hookOnce(method, object : XC_MethodReplacement() {
                        override fun replaceHookedMethod(param: MethodHookParam): Any? {
                            proceedSslHandler(param.args.getOrNull(1))
                            return null
                        }
                    })
                    if (ok || isHooked(method)) total++
                }
                current = current.superclass
            }
            hookedClientClasses.add(clazz)
            Logger.debug("✓ WebViewClient ssl hook (${clazz.name}): $total methods")
            return total > 0
        }
    }

    /** 调用 WebView / X5 的 SslErrorHandler.proceed() 继续加载，兼容自定义 handler 的方法名。 */
    private fun proceedSslHandler(handler: Any?): Boolean {
        if (handler == null) return false
        for (name in PROCEED_METHODS) {
            try {
                val method = handler.javaClass.getMethod(name)
                method.isAccessible = true
                method.invoke(handler)
                return true
            } catch (_: Throwable) {
            }
        }
        return false
    }
}
