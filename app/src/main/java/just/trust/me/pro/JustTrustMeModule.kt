package just.trust.me.pro

import android.app.Application
import android.os.Build
import de.robv.android.xposed.IXposedHookLoadPackage
import de.robv.android.xposed.XC_MethodHook
import de.robv.android.xposed.callbacks.XC_LoadPackage.LoadPackageParam
import just.trust.me.pro.hook.ConscryptHook
import just.trust.me.pro.hook.CronetHook
import just.trust.me.pro.hook.DeferredHooks
import just.trust.me.pro.hook.DynamicPinningHook
import just.trust.me.pro.hook.Hook
import just.trust.me.pro.hook.JsseHook
import just.trust.me.pro.hook.NetworkSecurityHook
import just.trust.me.pro.hook.OkHttpHook
import just.trust.me.pro.hook.ObfuscatedOkHttpHook
import just.trust.me.pro.hook.ThirdPartyHook
import just.trust.me.pro.hook.WebViewHook
import just.trust.me.pro.util.Logger

class JustTrustMeModule : IXposedHookLoadPackage {
    private val deferredHooks = DeferredHooks()

    override fun handleLoadPackage(lpparam: LoadPackageParam) {
        // 不注入 system_server：Android 14+ 系统框架内直接替换 TrustManager 风险高且无必要
        if (lpparam.packageName == "android") {
            Logger.debug("skip package android")
            return
        }
        Logger.info("Loading hooks for ${lpparam.packageName} (SDK ${Build.VERSION.SDK_INT})")
        deferredHooks.bindClassLoader(lpparam.classLoader)

        HOOKS.forEach { hook ->
            try {
                hook.install(lpparam)
            } catch (e: Throwable) {
                Logger.warn("Failed init ${hook.javaClass.simpleName}: ${e.message}")
            }
        }

        registerDeferredTargets(lpparam.classLoader)
        watchApplicationClassLoader()
        deferredHooks.schedule()
    }

    /**
     * 登记需要延迟解析的目标类：App 的 split APK / 插件 ClassLoader 可能在
     * Application 创建后才完整，已加载的类立即 hook，未加载的随重试补齐。
     */
    private fun registerDeferredTargets(classLoader: ClassLoader) {
        OkHttpHook.TARGET_CLASSES.forEach { className ->
            registerIfMissing(className, classLoader) { OkHttpHook.hookClassByName(className, it) }
        }
        ThirdPartyHook.TARGET_CLASSES.forEach { className ->
            registerIfMissing(className, classLoader) { ThirdPartyHook.hookClassByName(className, it) }
        }
        CronetHook.TARGET_CLASSES.forEach { className ->
            registerIfMissing(className, classLoader) { CronetHook.hookClassByName(className, it) }
        }
        registerIfMissing(WebViewHook.X5_CLIENT_CLASS, classLoader) { WebViewHook.hookX5Client(it) }
    }

    /** 仅登记当前尚未加载的类；已加载类已在 install 阶段处理，避免重复 hook 与重复日志。 */
    private fun registerIfMissing(name: String, classLoader: ClassLoader, hook: (Class<*>) -> Boolean) {
        if (Hook.findClassOrNull(name, classLoader) == null) {
            deferredHooks.register(name, hook)
        }
    }

    private fun watchApplicationClassLoader() {
        // App 的 split apk / 插件 ClassLoader 通常在 Application 创建后才完整就绪
        for (method in Application::class.java.declaredMethods) {
            if (method.name == "attach" && method.parameterTypes.size == 1) {
                Hook.hookOnce(method, object : XC_MethodHook() {
                    override fun afterHookedMethod(param: MethodHookParam) {
                        val context = param.args.firstOrNull()
                        val cl = try {
                            context?.javaClass?.getMethod("getClassLoader")?.invoke(context) as? ClassLoader
                        } catch (_: Throwable) {
                            null
                        }
                        deferredHooks.bindClassLoader(cl ?: param.thisObject.javaClass.classLoader)
                        deferredHooks.schedule()
                    }
                })
                break
            }
        }
    }

    private companion object {
        val HOOKS: List<Hook> = listOf(
            JsseHook,
            ConscryptHook,
            OkHttpHook,
            ObfuscatedOkHttpHook,
            WebViewHook,
            NetworkSecurityHook,
            ThirdPartyHook,
            CronetHook,
            DynamicPinningHook,
        )
    }
}
