package just.trust.me.pro

import android.app.Application
import android.os.Handler
import android.os.Looper
import de.robv.android.xposed.IXposedHookLoadPackage
import de.robv.android.xposed.XC_MethodHook
import de.robv.android.xposed.callbacks.XC_LoadPackage.LoadPackageParam
import just.trust.me.pro.hook.BaseHook
import just.trust.me.pro.hook.ConscryptHook
import just.trust.me.pro.hook.NetworkSecurityHook
import just.trust.me.pro.hook.OkHttpHook
import just.trust.me.pro.hook.SSLHook
import just.trust.me.pro.hook.ThirdPartyHook
import just.trust.me.pro.hook.WebViewHook
import just.trust.me.pro.util.LogUtils
import java.util.concurrent.ConcurrentHashMap

class Main : IXposedHookLoadPackage {
    private val okHttpHook = OkHttpHook()
    private val thirdPartyHook = ThirdPartyHook()
    private val webViewHook = WebViewHook()

    // 尚未成功 hook 的类名 -> hook 动作（返回 true 才从 pending 移除）
    private val pendingTargets = ConcurrentHashMap<String, (Class<*>) -> Boolean>()
    @Volatile private var activeClassLoader: ClassLoader? = null
    @Volatile private var retryScheduled = false

    override fun handleLoadPackage(lpparam: LoadPackageParam) {
        // 不注入 system_server 本身（Android 14+ 系统框架内直接替换 TrustManager 风险高且无必要）
        if (lpparam.packageName == "android") {
            LogUtils.debug("skip package android")
            return
        }
        activeClassLoader = lpparam.classLoader
        LogUtils.info("Loading hooks for ${lpparam.packageName} (SDK ${android.os.Build.VERSION.SDK_INT})")

        val immediateHooks = listOf<BaseHook>(
            SSLHook(),
            ConscryptHook(),
            okHttpHook,
            webViewHook,
            NetworkSecurityHook(),
            thirdPartyHook
        )
        immediateHooks.forEach { hook ->
            try {
                hook.initHook(lpparam)
            } catch (e: Throwable) {
                LogUtils.warn("Failed init ${hook.javaClass.simpleName}: ${e.message}")
            }
        }

        registerDeferredTargets(lpparam.classLoader)
        installApplicationClassLoaderHook()
        schedulePendingRetry()
    }

    private fun registerDeferredTargets(cl: ClassLoader) {
        // 统一从各 Hook 自身的目标类集合登记（hookClassByName 内部幂等）：
        // 已加载的立即尝试 hook，未加载的留在 pendingTargets 中随重试补齐，消除先查后登记的竞态窗口。
        for (name in OkHttpHook.PINNER_CLASSES + OkHttpHook.HOSTNAME_VERIFIER_CLASSES) {
            pendingTargets[name] = { cls -> okHttpHook.hookClassByName(name, cls) }
        }
        for (name in ThirdPartyHook.TARGET_CLASSES) {
            pendingTargets[name] = { cls -> thirdPartyHook.hookClassByName(name, cls) }
        }
        if (BaseHook.findClassOrNull(WebViewHook.X5_CLIENT_CLASS, cl) == null) {
            pendingTargets[WebViewHook.X5_CLIENT_CLASS] = { cls -> webViewHook.hookX5ClientClass(cls) }
        }
    }

    private fun installApplicationClassLoaderHook() {
        // App 的 split apk / 插件 ClassLoader 通常在 Application 创建后才完整就绪
        for (m in Application::class.java.declaredMethods) {
            if (m.name == "attach" && m.parameterTypes.size == 1) {
                BaseHook.hookOnce(m, object : XC_MethodHook() {
                    override fun afterHookedMethod(param: MethodHookParam) {
                        val ctx = param.args.firstOrNull()
                        val cl = try {
                            ctx?.javaClass?.getMethod("getClassLoader")?.invoke(ctx) as? ClassLoader
                        } catch (_: Throwable) { null }
                        activeClassLoader = cl ?: param.thisObject.javaClass.classLoader
                        schedulePendingRetry()
                    }
                })
                break
            }
        }
    }

    private fun drainPendingTargets() {
        val cl = activeClassLoader ?: return
        for ((name, action) in pendingTargets.entries.toList()) {
            val cls = BaseHook.findClassOrNull(name, cl) ?: continue
            try {
                if (action(cls)) {
                    pendingTargets.remove(name)
                    LogUtils.info("Deferred class hooked $name (cl=${cl.javaClass.simpleName})")
                }
            } catch (e: Throwable) {
                LogUtils.warn("Deferred class hook failed $name: ${e.message}")
            }
        }
    }

    private fun schedulePendingRetry() {
        if (pendingTargets.isEmpty()) return
        drainPendingTargets()
        if (retryScheduled || pendingTargets.isEmpty()) return
        val looper = Looper.getMainLooper() ?: return
        retryScheduled = true
        val handler = Handler(looper)
        val delays = longArrayOf(500L, 1500L, 4000L, 10000L, 20000L)
        for (d in delays) {
            handler.postDelayed({
                drainPendingTargets()
                if (d == delays.last()) retryScheduled = false
            }, d)
        }
    }
}
